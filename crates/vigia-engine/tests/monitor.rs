use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

use vigia_engine::{Engine, monitor::Monitor, system::*};
use vigia_protocol::*;

const FULL: Coverage = Coverage {
    level: Level::Full,
    reason: None,
};
const BASIC: Coverage = Coverage {
    level: Level::Basic,
    reason: Some(BasicReason::NotElevated),
};
const WIFI: &str = "192.168.1.10:50000";
const VPN: &str = "10.8.0.2:50000";
const WEB: &str = "93.184.216.34:443";

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn info(pid: u32, name: &str, parent_pid: u32) -> ProcessInfo {
    ProcessInfo {
        pid,
        started_ms: pid.into(),
        parent_pid,
        name: name.into(),
        path: Some(format!(r"C:\{name}")),
        command_line: Some("--password=secret".into()),
        user: Some(r"PC\ana".into()),
    }
}

fn key(pid: u32) -> ProcessKey {
    ProcessKey {
        pid,
        started_ms: pid.into(),
    }
}

/// Chrome (10) is a child of explorer (1); the tunnel (20) and the system (4) are separate.
fn monitor_with(coverage: Coverage) -> Monitor {
    let mut monitor = Monitor::new(coverage);
    let processes = vec![
        info(1, "explorer.exe", 0),
        info(4, "System", 0),
        info(10, "chrome.exe", 1),
        info(20, "lightway.exe", 4),
    ];
    monitor.set_adapters(&[Adapter {
        addresses: vec![addr(VPN).ip()],
        tunnel: true,
    }]);
    monitor.set_processes(processes, 1_000);
    monitor.set_sockets(&[], 1_000);
    monitor.tick(1_000);
    monitor
}

fn traffic(pid: u32, local: &str, remote: &str, bytes: u32) -> SourceEvent {
    SourceEvent::Traffic {
        proto: Proto::Tcp,
        local: addr(local),
        remote: addr(remote),
        pid,
        received: true,
        bytes,
    }
}

fn query(view: View) -> Query {
    Query {
        view,
        filter: String::new(),
        sort: None,
        process: None,
        offset: 0,
        limit: 50,
    }
}

fn sorted(view: View, column: Column, desc: bool) -> Query {
    Query {
        sort: Some(Sort { column, desc }),
        ..query(view)
    }
}

fn processes(monitor: &Monitor, query: &Query, now: u64) -> Vec<ProcessRow> {
    match monitor.query(query, now) {
        Event::ProcessRows { rows, .. } => rows,
        other => panic!("{other:?}"),
    }
}

fn connections(monitor: &Monitor, query: &Query, now: u64) -> Vec<ConnectionRow> {
    match monitor.query(query, now) {
        Event::ConnectionRows { rows, .. } => rows,
        other => panic!("{other:?}"),
    }
}

fn ports(monitor: &Monitor, query: &Query, now: u64) -> Vec<PortRow> {
    match monitor.query(query, now) {
        Event::PortRows { rows, .. } => rows,
        other => panic!("{other:?}"),
    }
}

fn totals(monitor: &Monitor) -> (Option<u64>, Option<u64>) {
    match monitor.status() {
        Event::MonitorStatus {
            down_rate, up_rate, ..
        } => (down_rate, up_rate),
        other => panic!("{other:?}"),
    }
}

fn top(monitor: &Monitor) -> Option<(String, u64)> {
    match monitor.status() {
        Event::MonitorStatus { top, .. } => top.map(|top| (top.name, top.rate)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn totals_come_from_the_adapters_even_in_basic_mode() {
    let mut monitor = monitor_with(BASIC);
    monitor.set_counters(Counters::from([(1, (5_000, 700)), (2, (0, 0))]), 1_000);
    assert_eq!(
        totals(&monitor),
        (None, None),
        "one reading is not enough to know"
    );
    monitor.set_counters(Counters::from([(1, (7_000, 900)), (2, (400, 0))]), 2_000);
    assert_eq!(totals(&monitor), (Some(2_400), Some(200)));
    // Average of the last two, like those of each program.
    monitor.set_counters(Counters::from([(1, (7_000, 900)), (2, (400, 0))]), 4_000);
    assert_eq!(totals(&monitor), (Some(1_200), Some(100)));
    monitor.set_counters(Counters::from([(1, (7_000, 900)), (2, (400, 0))]), 5_000);
    assert_eq!(totals(&monitor), (Some(0), Some(0)));
    assert_eq!(top(&monitor), None);
}

#[test]
fn without_adapters_the_speed_is_unknown() {
    let mut monitor = Monitor::new(FULL);
    monitor.set_counters(Counters::from([(1, (0, 0))]), 1_000);
    monitor.set_counters(Counters::from([(1, (5_000, 700))]), 2_000);
    assert_eq!(totals(&monitor), (Some(5_000), Some(700)));
    monitor.set_counters(Counters::new(), 3_000);
    assert_eq!(totals(&monitor), (None, None));
}

#[test]
fn restarted_or_new_counters_are_not_a_peak() {
    let mut monitor = monitor_with(FULL);
    let huge = 9_000_000_000;
    monitor.set_counters(Counters::from([(1, (huge, huge))]), 1_000);
    monitor.set_counters(Counters::from([(1, (10, 10))]), 2_000);
    assert_eq!(totals(&monitor), (Some(0), Some(0)));
    // The Wi-Fi comes back, with everything it had already counted.
    monitor.set_counters(Counters::from([(1, (10, 10)), (2, (huge, huge))]), 3_000);
    assert_eq!(totals(&monitor), (Some(0), Some(0)));
}

#[test]
fn the_top_application_adds_all_its_processes() {
    let mut monitor = monitor_with(FULL);
    monitor.set_adapters(&[]);
    assert_eq!(top(&monitor), None, "no traffic");
    monitor.apply(
        SourceEvent::ProcessStarted(info(11, "chrome.exe", 1)),
        1_000,
    );
    monitor.apply(traffic(1, WIFI, WEB, 1_500), 1_500);
    for pid in [10, 11] {
        monitor.apply(traffic(pid, WIFI, WEB, 1_000), 1_500);
    }
    monitor.tick(2_000);
    assert_eq!(top(&monitor), Some(("chrome.exe".into(), 2_000)));
    monitor.tick(4_000);
    assert_eq!(top(&monitor), None);
}

#[test]
fn the_vpn_itself_is_never_the_top_application() {
    let mut monitor = monitor_with(FULL);
    monitor.apply(traffic(10, VPN, WEB, 1_000), 1_500);
    monitor.apply(traffic(20, WIFI, "203.0.113.1:1194", 1_050), 1_500);
    monitor.tick(2_000);
    assert_eq!(top(&monitor), Some(("chrome.exe".into(), 1_000)));
    // During a pause, what the VPN sends to stay alive does not count either.
    monitor.apply(traffic(20, WIFI, "203.0.113.1:1194", 50), 3_500);
    monitor.tick(4_000);
    assert_eq!(top(&monitor), None);
}

#[test]
fn without_events_from_the_tunnel_everyone_competes() {
    let mut monitor = monitor_with(FULL);
    monitor.apply(traffic(10, WIFI, WEB, 1_000), 1_500);
    monitor.tick(2_000);
    assert_eq!(top(&monitor), Some(("chrome.exe".into(), 1_000)));
}

#[test]
fn loopback_is_not_network_use() {
    let mut monitor = monitor_with(FULL);
    monitor.apply(traffic(10, "127.0.0.1:1", "127.0.0.1:2", 1_000), 1_500);
    monitor.tick(2_000);
    assert_eq!(top(&monitor), None);
}

#[test]
fn search_needs_every_word() {
    let mut monitor = monitor_with(FULL);
    monitor.apply(traffic(10, WIFI, WEB, 1), 1_500);
    monitor.apply(traffic(10, WIFI, "93.184.216.34:80", 1), 1_500);
    monitor.apply(traffic(20, WIFI, "203.0.113.1:443", 1), 1_500);
    let search = Query {
        filter: " CHROME  443 ".into(),
        ..query(View::Connections)
    };
    let rows = connections(&monitor, &search, 1_500);
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].remote.port, rows[0].process), (443, Some(key(10))));
}

#[test]
fn unknown_values_sort_last() {
    let mut monitor = monitor_with(FULL);
    for (n, rtt_us) in [(1, Some(900)), (2, None), (3, Some(100))] {
        let remote = format!("93.184.216.{n}:443");
        monitor.apply(traffic(10, WIFI, &remote, 1), 1_500);
        let stats = TcpStats {
            rtt_us,
            retransmits: 0,
        };
        monitor.set_stats(&[(addr(WIFI), addr(&remote))], vec![Some(stats)]);
    }
    let order = |desc| {
        let rows = connections(
            &monitor,
            &sorted(View::Connections, Column::Rtt, desc),
            1_500,
        );
        rows.iter().map(|row| row.rtt_us).collect::<Vec<_>>()
    };
    assert_eq!(order(false), [Some(100), Some(900), None]);
    assert_eq!(order(true), [Some(900), Some(100), None]);
}

#[test]
fn sorting_or_searching_flattens_the_tree() {
    let monitor = monitor_with(FULL);
    let names = |query: &Query| {
        let rows = processes(&monitor, query, 1_500);
        rows.into_iter()
            .map(|row| (row.name, row.depth))
            .collect::<Vec<_>>()
    };
    let expect = |list: &[(&str, u16)]| {
        list.iter()
            .map(|(n, d)| (n.to_string(), *d))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names(&query(View::Processes)),
        expect(&[
            ("explorer.exe", 0),
            ("chrome.exe", 1),
            ("System", 0),
            ("lightway.exe", 1)
        ])
    );
    assert_eq!(
        names(&sorted(View::Processes, Column::Name, false)),
        expect(&[
            ("chrome.exe", 0),
            ("explorer.exe", 0),
            ("lightway.exe", 0),
            ("System", 0)
        ])
    );
    let search = Query {
        filter: "chrome".into(),
        ..query(View::Processes)
    };
    assert_eq!(names(&search), expect(&[("chrome.exe", 0)]));
}

#[test]
fn foreign_column_is_bad_request() {
    let monitor = monitor_with(FULL);
    let event = monitor.query(&sorted(View::Ports, Column::Rtt, false), 1_500);
    assert!(matches!(
        event,
        Event::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));
}

#[test]
fn offset_past_the_end_is_empty() {
    let monitor = monitor_with(FULL);
    let far = Query {
        offset: 9_999,
        ..query(View::Processes)
    };
    let event = monitor.query(&far, 1_500);
    assert!(
        matches!(event, Event::ProcessRows { total: 4, offset: 9_999, rows } if rows.is_empty())
    );
}

#[test]
fn basic_level_has_null_bytes() {
    let monitor = monitor_with(BASIC);
    let row = &processes(&monitor, &query(View::Processes), 1_500)[0];
    assert_eq!(
        (row.down_rate, row.down_bytes, row.up_rate, row.up_bytes),
        (None, None, None, None)
    );
}

#[test]
fn existing_items_are_not_new() {
    let mut monitor = monitor_with(FULL);
    monitor.apply(SourceEvent::ProcessStarted(info(30, "new.exe", 1)), 5_000);
    let states = |now| {
        let rows = processes(&monitor, &query(View::Processes), now);
        rows.into_iter()
            .map(|row| (row.key.pid, row.state))
            .collect::<HashMap<_, _>>()
    };
    assert_eq!(states(1_100)[&10], RowState::Normal);
    assert_eq!(states(5_100)[&30], RowState::New);
    assert_eq!(states(7_001)[&30], RowState::Normal);
}

#[test]
fn exposure_depends_on_the_address() {
    let mut monitor = monitor_with(FULL);
    let expected = [
        ("127.0.0.1:1", Exposure::Local),
        ("[::1]:2", Exposure::Local),
        ("0.0.0.0:3", Exposure::Exposed),
        ("[::]:4", Exposure::Exposed),
        ("192.168.1.10:5", Exposure::Exposed),
    ];
    let sockets = expected.map(|(local, _)| Socket {
        proto: Proto::Tcp,
        local: addr(local),
        remote: None,
        state: Some(TcpState::Listen),
        pid: Some(4),
    });
    monitor.set_sockets(&sockets, 1_500);
    let rows = ports(&monitor, &sorted(View::Ports, Column::Port, false), 1_500);
    let found: Vec<_> = rows.iter().map(|row| row.exposure).collect();
    assert_eq!(found, expected.map(|(_, exposure)| exposure));
    assert_eq!(rows[0].process_name.as_deref(), Some("System"));
    let system = &processes(
        &monitor,
        &sorted(View::Processes, Column::Ports, true),
        1_500,
    )[0];
    assert_eq!((system.name.as_str(), system.ports), ("System", 5));
}

#[test]
fn process_filter_limits_connections() {
    let mut monitor = monitor_with(FULL);
    monitor.apply(traffic(10, WIFI, WEB, 1), 1_500);
    monitor.apply(traffic(20, WIFI, "203.0.113.1:1194", 1), 1_500);
    let one = Query {
        process: Some(key(20)),
        ..query(View::Connections)
    };
    let rows = connections(&monitor, &one, 1_500);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].process, Some(key(20)));
}

#[test]
fn detail_has_history_and_command_line() {
    let mut monitor = monitor_with(FULL);
    monitor.apply(traffic(10, WIFI, WEB, 70), 1_500);
    monitor.apply(traffic(10, "127.0.0.1:1", "127.0.0.1:2", 5), 1_500);
    monitor.tick(2_000);
    let Event::ProcessDetail {
        process,
        command_line,
        loopback_bytes,
        down,
        ..
    } = monitor.detail(key(10), 2_000)
    else {
        panic!()
    };
    assert_eq!(
        (process.connections, loopback_bytes, down),
        (2, Some(5), vec![70])
    );
    assert_eq!(command_line.as_deref(), Some("--password=secret"));
    let missing = monitor.detail(key(99), 2_000);
    assert!(matches!(
        missing,
        Event::Error {
            code: ErrorCode::NotFound,
            ..
        }
    ));
}

#[test]
fn csv_is_safe_to_open() {
    let mut monitor = monitor_with(FULL);
    monitor.apply(
        SourceEvent::ProcessStarted(info(30, "=cmd,\"x\"", 1)),
        1_500,
    );
    let (csv, rows) = monitor.csv(&query(View::Processes), ',', 1_500).unwrap();
    assert_eq!(rows, 5);
    assert!(csv.starts_with("\u{feff}name,pid,"));
    assert!(csv.contains("\r\n\"'=cmd,\"\"x\"\"\",30,"));
    assert!(csv.ends_with("\r\n") && !csv.replace("\r\n", "").contains('\n'));
    assert!(!csv.contains("secret"));
}

#[test]
fn csv_quotes_the_chosen_separator() {
    let mut monitor = monitor_with(FULL);
    monitor.apply(SourceEvent::ProcessStarted(info(30, "a;b.exe", 1)), 1_500);
    let (csv, _) = monitor.csv(&query(View::Processes), ';', 1_500).unwrap();
    assert!(csv.starts_with("\u{feff}name;pid;"));
    assert!(csv.contains("\r\n\"a;b.exe\";30;"));
}

#[test]
fn csv_ignores_the_page() {
    let mut monitor = monitor_with(FULL);
    for n in 0..600 {
        monitor.apply(
            traffic(10, WIFI, &format!("93.184.216.34:{}", 1_000 + n), 1),
            1_500,
        );
    }
    let page = Query {
        offset: 10,
        ..query(View::Connections)
    };
    let (csv, rows) = monitor.csv(&page, ',', 1_500).unwrap();
    assert_eq!((rows, csv.lines().count()), (600, 601));
    assert_eq!(
        csv.lines().next().unwrap(),
        "\u{feff}name,pid,proto,local,remote,state,down_bytes,up_bytes,rtt,retransmits,age"
    );
}

#[test]
fn stats_are_polled_in_turns() {
    let mut monitor = monitor_with(FULL);
    let sockets: Vec<_> = (0..1_200)
        .map(|n| Socket {
            proto: Proto::Tcp,
            local: addr(WIFI),
            remote: Some(addr(&format!("93.184.216.34:{}", 1_000 + n))),
            state: Some(TcpState::Established),
            pid: Some(10),
        })
        .collect();
    monitor.set_sockets(&sockets, 1_500);
    let mut asked = std::collections::HashSet::new();
    for _ in 0..3 {
        let targets = monitor.stats_targets(500);
        assert!(targets.len() <= 500);
        asked.extend(targets);
    }
    assert_eq!(asked.len(), 1_200);
    assert_eq!(monitor.stats_targets(500).len(), 500);
}

#[test]
fn signature_is_checked_when_a_program_starts() {
    let mut monitor = monitor_with(FULL);
    assert_eq!(monitor.take_pending_paths().len(), 4);
    assert!(monitor.take_pending_paths().is_empty());
    let valid = Signature {
        status: SignatureStatus::Valid,
        signer: Some("Google LLC".into()),
    };
    monitor.set_signature(r"C:\chrome.exe", valid.clone());
    // The file may have changed since last time: it is checked again, without losing what is known.
    monitor.apply(
        SourceEvent::ProcessStarted(info(40, "chrome.exe", 1)),
        2_000,
    );
    assert_eq!(monitor.take_pending_paths(), [r"C:\chrome.exe"]);
    let rows = processes(&monitor, &sorted(View::Processes, Column::Pid, true), 2_000);
    assert_eq!((rows[0].key.pid, &rows[0].signature), (40, &valid));
}

/// A fake system with a single process.
struct FakeSystem(#[allow(dead_code)] mpsc::Sender<()>);

impl SystemSource for FakeSystem {
    fn start(&mut self, _: EventSink) -> Coverage {
        FULL
    }
    fn processes(&mut self) -> io::Result<Vec<ProcessInfo>> {
        Ok(vec![info(10, "chrome.exe", 0)])
    }
    fn sockets(&mut self) -> io::Result<Vec<Socket>> {
        Err(io::Error::other("there is none"))
    }
    fn adapters(&mut self) -> io::Result<Vec<Adapter>> {
        Ok(vec![])
    }
    fn counters(&mut self) -> io::Result<Counters> {
        Ok(Counters::new())
    }
    fn services(&mut self) -> io::Result<HashMap<u32, Vec<String>>> {
        Ok(HashMap::from([(10, vec!["Cliente DNS".into()])]))
    }
    fn tcp_stats(&mut self, flows: &[(SocketAddr, SocketAddr)]) -> Vec<Option<TcpStats>> {
        vec![None; flows.len()]
    }
    fn lost_events(&self) -> u64 {
        3
    }
    fn verifier(&self) -> Verifier {
        Arc::new(|_| Signature {
            status: SignatureStatus::Unsigned,
            signer: None,
        })
    }
}

#[test]
fn runner_feeds_and_stops() {
    let (alive, gone) = mpsc::channel();
    let mut engine = Engine::with_monitor(Box::new(FakeSystem(alive)));
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let events = engine.handle(Command::Query(query(View::Processes)));
        if let [Event::ProcessRows { rows, .. }] = &events[..]
            && let [row] = &rows[..]
            && row.services == ["Cliente DNS"]
            && row.signature.status == SignatureStatus::Unsigned
        {
            break;
        }
        assert!(Instant::now() < deadline, "{events:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    let events = engine.handle(Command::MonitorStatus);
    assert!(matches!(
        events[..],
        [Event::MonitorStatus {
            level: Level::Full,
            lost_events: 3,
            processes: 1,
            ..
        }]
    ));

    drop(engine);
    let closed = gone.recv_timeout(Duration::from_secs(1));
    assert_eq!(closed, Err(mpsc::RecvTimeoutError::Disconnected));
}

#[test]
fn export_writes_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("José and ports.csv");
    let mut engine = Engine::with_monitor(Box::new(FakeSystem(mpsc::channel().0)));
    let export = |path: &std::path::Path| Command::ExportCsv {
        query: query(View::Processes),
        path: path.to_str().unwrap().into(),
        separator: ';',
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    while engine.handle(export(&path)) != [Event::Exported { rows: 1 }] {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .contains("chrome.exe;10;")
    );
    let events = engine.handle(export(&dir.path().join("missing").join("a.csv")));
    assert!(matches!(
        events[..],
        [Event::Error {
            code: ErrorCode::NotFound | ErrorCode::Io,
            ..
        }]
    ));
}

#[test]
fn monitor_commands_without_monitor() {
    let events = Engine::new().handle(Command::MonitorStatus);
    assert!(matches!(
        events[..],
        [Event::Error {
            code: ErrorCode::Unavailable,
            ..
        }]
    ));
}
