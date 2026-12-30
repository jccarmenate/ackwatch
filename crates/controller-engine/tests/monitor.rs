use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io,
    net::{SocketAddr, SocketAddrV4},
    path::Path,
    sync::Mutex,
    sync::atomic::{AtomicU32, Ordering},
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

use controller_engine::{
    Engine,
    alerts::{Alerts, Who, severity},
    firewall::{Presence, Rules},
    inbound::{Inbound, Profile},
    journal::{Archive, Day, Found, Journal, Route, Shelf, Sum},
    monitor::Monitor,
    replay::PcapFileSource,
    source::{LinkType, PacketSource, RawPacket, SourceError},
    system::*,
    usage::Usage,
};
use controller_protocol::*;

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
/// The VPN's.
const SERVER: &str = "203.0.113.9:443";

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
    monitor.set_adapters(
        &[
            Adapter {
                addresses: vec![addr(VPN).ip()],
                tunnel: true,
                ..Adapter::default()
            },
            Adapter {
                addresses: vec![addr(WIFI).ip()],
                host_routes: vec![addr(SERVER).ip()],
                ..Adapter::default()
            },
        ],
        LATER,
    );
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
    monitor.set_adapters(&[], LATER);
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
fn what_goes_through_the_vpn_is_counted_once() {
    let mut monitor = monitor_with(FULL);
    monitor.count_usage(100);
    monitor.apply(traffic(10, VPN, WEB, 1_000), 1_500);
    monitor.apply(traffic(20, WIFI, SERVER, 1_050), 1_500);
    // What the VPN's program does on its own is its own, and so is what avoids the tunnel.
    monitor.apply(traffic(20, WIFI, WEB, 30), 1_500);
    monitor.apply(traffic(1, WIFI, WEB, 7), 1_500);
    monitor.count_usage(100);
    monitor.note_history(15, 1_500, true);
    monitor.tick(2_000);

    let used = |rows: Vec<ProcessRow>| {
        let used = rows.into_iter().filter(|row| row.down_bytes != Some(0));
        let used = used.map(|row| (row.key.pid, row.down_bytes.unwrap(), row.down_rate.unwrap()));
        used.collect::<HashSet<_>>()
    };
    let rows = processes(&monitor, &query(View::Processes), 2_000);
    let once = HashSet::from([(10, 1_000, 1_000), (20, 30, 30), (1, 7, 7)]);
    assert_eq!(used(rows), once);
    let Event::UsageRows { rows, .. } = monitor.query(&query(View::Usage), 2_000) else {
        panic!("no usage");
    };
    let total: u64 = rows.iter().map(|row| row.total).sum();
    assert_eq!(total, 1_037);
    let all = found(&monitor, &past(1, 0, By::Application));
    let down: u64 = trips(&all).iter().map(|trip| trip.5).sum();
    assert_eq!(down, 1_037);
    // Its connection is still there, with what it moves, and says what it is.
    let rows = connections(&monitor, &query(View::Connections), 2_000);
    let carrier = rows.iter().find(|row| row.scope == Scope::Carrier).unwrap();
    assert_eq!(carrier.process, Some(key(20)));
    assert_eq!(carrier.down_bytes, Some(1_050));

    // Without the VPN it is one more, and what it carried does not come back.
    monitor.set_adapters(&[], LATER);
    monitor.apply(traffic(20, WIFI, SERVER, 5), 2_500);
    monitor.count_usage(100);
    monitor.note_history(15, 2_500, true);
    let all = found(&monitor, &past(1, 0, By::Application));
    let down: u64 = trips(&all).iter().map(|trip| trip.5).sum();
    assert_eq!(down, 1_042);
}

#[test]
fn a_vpn_is_counted_if_nothing_else_tells_what_goes_through_it() {
    let mut monitor = monitor_with(FULL);
    monitor.apply(traffic(20, WIFI, SERVER, 1_050), 1_500);
    monitor.tick(2_000);
    assert_eq!(top(&monitor), Some(("lightway.exe".into(), 1_050)));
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
fn a_field_is_searched_only_where_it_belongs() {
    let mut monitor = monitor_with(FULL);
    // The number 10 is in the ends of all of them.
    monitor.apply(traffic(10, WIFI, WEB, 1), 1_500);
    monitor.apply(traffic(20, WIFI, "203.0.113.1:8443", 1), 1_500);
    monitor.apply(traffic(20, WIFI, "[2001:db8::1]:443", 1), 1_500);
    let found = |filter: &str| {
        let search = Query {
            filter: filter.into(),
            ..query(View::Connections)
        };
        let rows = connections(&monitor, &search, 1_500);
        rows.into_iter()
            .map(|row| row.remote.ip)
            .collect::<Vec<_>>()
    };
    let (web, far, six) = ("93.184.216.34", "203.0.113.1", "2001:db8::1");
    for (filter, rows) in [
        ("10", vec![web, far, six]),
        ("pid:10", vec![web]),
        ("pid:1", vec![]),
        ("PID:20 443", vec![far, six]),
        ("port:443", vec![web, six]),
        ("puerto:8000-9000", vec![far]),
        ("port:50000", vec![web, far, six]),
        ("program:Chrome", vec![web]),
        ("ip:203.0.113.1", vec![far]),
        ("ip:203.0.113.0/24", vec![far]),
        ("ip:93.0.0.0-94.0.0.0", vec![web]),
        ("ip:2001:db8::/32", vec![six]),
        ("-pid:10", vec![far, six]),
        ("-chrome -port:8443", vec![six]),
        ("programa:chrome,lightway", vec![]),
        // Still being written.
        ("pid:", vec![web, far, six]),
        ("-", vec![web, far, six]),
        // Not fields, but what is there.
        ("2001:db8::1", vec![six]),
        ("93.184.216.34:443", vec![web]),
    ] {
        assert_eq!(found(filter), rows, "{filter}");
    }
}

#[test]
fn a_search_that_cannot_be_is_told() {
    let monitor = monitor_with(FULL);
    for (view, filter, code, message) in [
        (
            View::Processes,
            "chrome port:80",
            ErrorCode::NoField,
            "port:",
        ),
        (View::Ports, "-País:es", ErrorCode::NoField, "País:"),
        (View::Usage, "pid:1", ErrorCode::NoField, "pid:"),
        (View::Connections, "pid:abc", ErrorCode::BadValue, "pid:abc"),
        (
            View::Connections,
            "port:9-1",
            ErrorCode::BadValue,
            "port:9-1",
        ),
        (
            View::Connections,
            "ip:1.2.3",
            ErrorCode::BadValue,
            "ip:1.2.3",
        ),
    ] {
        let search = Query {
            filter: filter.into(),
            ..query(view)
        };
        let message = message.into();
        let told = Event::Error { code, message };
        assert_eq!(monitor.query(&search, 1_500), told, "{filter}");
        assert_eq!(monitor.csv(&search, ';', 1_500), Err(told), "{filter}");
    }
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
fn only_those_that_use_the_network_and_their_parents() {
    let mut monitor = monitor_with(FULL);
    monitor.apply(traffic(10, WIFI, WEB, 1), 1_500);
    let names = |change: fn(&mut Query)| {
        let mut query = Query {
            active: true,
            ..query(View::Processes)
        };
        change(&mut query);
        let rows = processes(&monitor, &query, 1_500).into_iter();
        rows.map(|row| (row.name, row.depth)).collect::<Vec<_>>()
    };
    let expected = [("explorer.exe".to_string(), 0), ("chrome.exe".into(), 1)];
    assert_eq!(names(|_| ()), expected, "the parent, to keep the tree");
    let chrome = [("chrome.exe".to_string(), 0)];
    assert_eq!(names(|query| query.filter = "exe".into()), chrome);
    let by_name = |query: &mut Query| {
        query.sort = Some(Sort {
            column: Column::Name,
            desc: false,
        });
    };
    assert_eq!(names(by_name), chrome);
}

fn resolved(pid: u32, name: &str) -> SourceEvent {
    SourceEvent::Resolved {
        pid,
        name: name.into(),
        // As Windows reports it.
        addresses: vec!["::ffff:93.184.216.34".parse().unwrap()],
    }
}

fn host(monitor: &Monitor) -> Option<(String, bool)> {
    let row = connections(monitor, &query(View::Connections), 9_000).remove(0);
    row.host.map(|host| (host.name, host.guess))
}

#[test]
fn the_name_is_the_one_its_process_asked_for() {
    let mut monitor = monitor_with(FULL);
    monitor.apply(resolved(20, "other.example"), 1_400);
    monitor.apply(resolved(10, "web.example"), 1_400);
    monitor.apply(traffic(10, WIFI, WEB, 1), 1_500);
    monitor.tick(2_000);
    assert_eq!(host(&monitor), Some(("web.example".into(), false)));
    // The same address under another name, later: the connection was not for that.
    monitor.apply(resolved(10, "later.example"), 8_000);
    monitor.tick(8_500);
    assert_eq!(host(&monitor), Some(("web.example".into(), false)));
    let search = Query {
        filter: "web.example".into(),
        ..query(View::Connections)
    };
    assert_eq!(connections(&monitor, &search, 9_000).len(), 1);
}

#[test]
fn a_remembered_name_is_a_guess_until_its_process_says() {
    let mut monitor = monitor_with(FULL);
    monitor.apply(traffic(10, WIFI, WEB, 1), 1_500);
    monitor.tick(1_600);
    assert_eq!(host(&monitor), None);
    let remembered = HashMap::from([(addr(WEB).ip(), "cdn.example".to_string())]);
    monitor.set_names(remembered);
    monitor.tick(1_700);
    assert_eq!(host(&monitor), Some(("cdn.example".into(), true)));
    // Forgetting it does not erase it from where it was already seen.
    monitor.set_names(HashMap::new());
    // Too late to be the question that opened it.
    monitor.apply(resolved(10, "late.example"), 5_000);
    monitor.tick(5_500);
    assert_eq!(host(&monitor), Some(("cdn.example".into(), true)));

    let mut monitor = monitor_with(FULL);
    monitor.apply(traffic(10, WIFI, WEB, 1), 1_500);
    monitor.set_names(HashMap::from([(addr(WEB).ip(), "cdn.example".into())]));
    monitor.tick(1_600);
    monitor.apply(resolved(10, "web.example"), 1_900);
    monitor.tick(2_000);
    assert_eq!(host(&monitor), Some(("web.example".into(), false)));
}

#[test]
fn the_age_is_the_real_one_or_unknown() {
    let mut monitor = Monitor::new(FULL);
    let socket = |port: u16, opened_ms| Socket {
        proto: Proto::Tcp,
        local: addr(WIFI),
        remote: Some(addr(&format!("93.184.216.34:{port}"))),
        state: Some(TcpState::Established),
        pid: None,
        opened_ms,
    };
    let before = [socket(1, Some(200)), socket(2, None)];
    monitor.set_sockets(&before, 5_000);
    let after = [before.to_vec(), vec![socket(3, None)]].concat();
    monitor.set_sockets(&after, 6_000);
    let rows = connections(&monitor, &query(View::Connections), 6_000);
    let since: Vec<_> = rows.iter().map(|row| row.since_ms).collect();
    assert_eq!(since, [Some(200), None, Some(6_000)]);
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
        ("0.0.0.0:3", Exposure::ExposedUnknown),
        ("[::]:4", Exposure::ExposedUnknown),
        ("192.168.1.10:5", Exposure::ExposedUnknown),
    ];
    let sockets = expected.map(|(local, _)| Socket {
        proto: Proto::Tcp,
        local: addr(local),
        remote: None,
        state: Some(TcpState::Listen),
        pid: Some(4),
        opened_ms: None,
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
        "\u{feff}name,pid,proto,local,remote,host,country,owner,listed,state,down_bytes,up_bytes,rtt,retransmits,age"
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
            opened_ms: None,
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

#[test]
fn each_application_has_its_account() {
    let mut monitor = monitor_with(FULL);
    monitor.apply(
        SourceEvent::ProcessStarted(info(11, "chrome.exe", 10)),
        1_000,
    );
    monitor.apply(traffic(10, WIFI, WEB, 100), 1_100);
    monitor.apply(traffic(11, WIFI, WEB, 20), 1_100);
    monitor.apply(traffic(10, "127.0.0.1:1", "127.0.0.1:2", 999), 1_100);
    monitor.count_usage(100);
    monitor.count_usage(100);
    // The process goes, but not what it used.
    let stopped = |pid: u32| SourceEvent::ProcessStopped {
        pid,
        started_ms: pid.into(),
    };
    monitor.apply(stopped(11), 1_200);
    monitor.apply(traffic(11, WIFI, WEB, 3), 1_300);
    monitor.count_usage(101);
    monitor.tick(500_000);
    monitor.count_usage(101);
    let rows = |query: &Query| match monitor.query(query, 500_000) {
        Event::UsageRows { rows, .. } => rows,
        event => panic!("{event:?}"),
    };
    let all = rows(&query(View::Usage));
    let [row] = &all[..] else { panic!("{all:?}") };
    assert_eq!(
        (&*row.name, row.today, row.total),
        ("chrome.exe", Some(3), 123)
    );
    assert_eq!((row.down_bytes, row.up_bytes), (123, 0));
    let nothing = Query {
        filter: "firefox".into(),
        ..query(View::Usage)
    };
    assert!(rows(&nothing).is_empty());
    let (csv, count) = monitor.csv(&query(View::Usage), ',', 0).unwrap();
    assert_eq!(count, 1);
    assert!(csv.contains("name,today,total,down_bytes,up_bytes,quota,path"));
}

#[test]
fn the_ignored_are_not_counted_nor_the_top_application() {
    let mut monitor = monitor_with(FULL);
    let row = |monitor: &Monitor| match monitor.query(&query(View::Usage), 2_000) {
        Event::UsageRows { rows, .. } => rows[0].clone(),
        event => panic!("{event:?}"),
    };
    monitor.apply(traffic(10, WIFI, WEB, 100), 1_100);
    monitor.count_usage(100);
    monitor.ignore("chrome.exe", true).unwrap();
    monitor.apply(traffic(10, WIFI, WEB, 1_000), 1_500);
    monitor.count_usage(100);
    monitor.tick(2_000);
    assert_eq!((row(&monitor).total, row(&monitor).ignored), (100, true));
    assert_eq!(top(&monitor), None);
    let (csv, _) = monitor.csv(&query(View::Usage), ',', 0).unwrap();
    assert!(csv.contains("chrome.exe,,,,,,"), "{csv}");
    // What it used meanwhile does not come back.
    monitor.ignore("chrome.exe", false).unwrap();
    monitor.count_usage(100);
    assert_eq!((row(&monitor).total, row(&monitor).ignored), (100, false));
    assert!(top(&monitor).is_some());
    assert!(monitor_with(BASIC).ignore("chrome.exe", true).is_err());
}

#[test]
fn without_measuring_nothing_goes_into_the_account() {
    let mut monitor = monitor_with(BASIC);
    monitor.count_usage(100);
    assert_eq!(*monitor.usage(), Usage::default());
}

/// A disk that cannot be read, if asked to.
#[derive(Clone, Default)]
struct Disk {
    usage: Arc<Mutex<Usage>>,
    days: Arc<Mutex<BTreeMap<u32, Day>>>,
    alerts: Arc<Mutex<Alerts>>,
    broken: Option<io::ErrorKind>,
    /// The program has more connections than one.
    more: bool,
}

impl Archive for Disk {
    fn days(&self) -> io::Result<Vec<u32>> {
        Ok(self.days.lock().unwrap().keys().copied().collect())
    }
    fn load(&self, day: u32) -> io::Result<Day> {
        match self.broken {
            Some(why) => Err(why.into()),
            None => {
                let days = self.days.lock().unwrap();
                Ok(days.get(&day).cloned().unwrap_or_default())
            }
        }
    }
    fn save(&self, day: u32, rows: &Day) -> io::Result<()> {
        self.days.lock().unwrap().insert(day, rows.clone());
        Ok(())
    }
    fn remove(&self, day: u32) -> io::Result<()> {
        self.days.lock().unwrap().remove(&day);
        Ok(())
    }
    fn clear(&self) -> io::Result<()> {
        self.days.lock().unwrap().clear();
        Ok(())
    }
    fn load_alerts(&self) -> io::Result<Alerts> {
        match self.broken {
            Some(why) => Err(why.into()),
            None => Ok(self.alerts.lock().unwrap().clone()),
        }
    }
    fn save_alerts(&self, alerts: &Alerts) -> io::Result<()> {
        *self.alerts.lock().unwrap() = alerts.clone();
        Ok(())
    }
}

const TODAY: u32 = 1_000;

struct Counting(FakeSystem, Disk);

impl SystemSource for Counting {
    fn start(&mut self, sink: EventSink) -> Coverage {
        sink(SourceEvent::ProcessStarted(info(10, "chrome.exe", 0)));
        sink(traffic(10, WIFI, WEB, 100));
        if self.1.more {
            sink(traffic(10, WIFI, SERVER, 0));
            sink(traffic(10, WIFI, "[2001:db8::1]:443", 0));
            sink(SourceEvent::Traffic {
                proto: Proto::Udp,
                local: addr(WIFI),
                remote: addr("8.8.8.8:53"),
                pid: 10,
                received: true,
                bytes: 0,
            });
        }
        FULL
    }
    fn load_usage(&self) -> io::Result<Usage> {
        match self.1.broken {
            Some(why) => Err(why.into()),
            None => Ok(self.1.usage.lock().unwrap().clone()),
        }
    }
    fn save_usage(&self, usage: &Usage) -> io::Result<()> {
        *self.1.usage.lock().unwrap() = usage.clone();
        Ok(())
    }
    fn processes(&mut self) -> io::Result<Vec<ProcessInfo>> {
        self.0.processes()
    }
    fn sockets(&mut self) -> io::Result<Vec<Socket>> {
        self.0.sockets()
    }
    fn adapters(&mut self) -> io::Result<Vec<Adapter>> {
        self.0.adapters()
    }
    fn proxies(&mut self) -> io::Result<Vec<ProxySetting>> {
        self.0.proxies()
    }
    fn counters(&mut self) -> io::Result<Counters> {
        self.0.counters()
    }
    fn services(&mut self) -> io::Result<HashMap<u32, Vec<String>>> {
        self.0.services()
    }
    fn names(&mut self) -> io::Result<HashMap<std::net::IpAddr, String>> {
        self.0.names()
    }
    fn tcp_stats(&mut self, flows: &[(SocketAddr, SocketAddr)]) -> Vec<Option<TcpStats>> {
        self.0.tcp_stats(flows)
    }
    fn lost_events(&self) -> Option<u64> {
        self.0.lost_events()
    }
    fn day(&self) -> u32 {
        TODAY
    }
    fn hour(&self) -> u8 {
        self.0.hour()
    }
    fn archive(&self) -> Arc<dyn Archive> {
        Arc::new(self.1.clone())
    }
    fn verifier(&self) -> Verifier {
        self.0.verifier()
    }
    fn probe(&self) -> Arc<dyn Probe> {
        self.0.probe()
    }
}

#[test]
fn the_account_survives_closing() {
    let total = |disk: &Disk| {
        disk.usage
            .lock()
            .unwrap()
            .rows(TODAY)
            .first()
            .map(|row| row.total)
    };
    let run = |disk: &Disk| {
        let system = FakeSystem(mpsc::channel().0, Session::Fine);
        drop(Engine::with_monitor(Box::new(Counting(
            system,
            disk.clone(),
        ))));
    };
    let mut disk = Disk::default();
    run(&disk);
    assert_eq!(total(&disk), Some(100));
    run(&disk);
    assert_eq!(total(&disk), Some(200));
    // What cannot be read is not overwritten.
    disk.broken = Some(io::ErrorKind::ResourceBusy);
    run(&disk);
    assert_eq!(total(&disk), Some(200));
}

#[test]
fn it_says_that_the_saved_usage_is_damaged_and_not_that_it_is_busy() {
    for (broken, told) in [
        (None, false),
        (Some(io::ErrorKind::ResourceBusy), false),
        (Some(io::ErrorKind::InvalidData), true),
    ] {
        let system = FakeSystem(mpsc::channel().0, Session::Fine);
        let disk = Disk {
            broken,
            ..Disk::default()
        };
        let mut engine = Engine::with_monitor(Box::new(Counting(system, disk)));
        // By the time something has been measured, it has tried to read it.
        wait_for(
            &mut engine,
            &Command::MonitorStatus,
            |event| matches!(event, Event::MonitorStatus { processes: 1.., usage_damaged, .. } if *usage_damaged == told),
        );
    }
}

#[test]
fn quotas_are_only_set_while_measuring_and_with_sense() {
    let quota = |bytes, block| Quota {
        bytes,
        period: Period::Day,
        block,
    };
    let set = |name: &str, quota| Command::SetQuota {
        name: name.into(),
        quota: Some(quota),
    };
    let mut engine = Engine::with_monitor(Box::new(Counting(
        FakeSystem(mpsc::channel().0, Session::Fine),
        Disk::default(),
    )));
    // It has been measured already.
    let start = std::time::Instant::now();
    let answer = loop {
        let answer = engine.handle(set("chrome.exe", quota(100, true))).remove(0);
        if matches!(
            &answer,
            Event::QuotaStatus {
                notice: Some(_),
                ..
            }
        ) {
            break answer;
        }
        assert!(start.elapsed().as_secs() < 5, "{answer:?}");
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let Event::QuotaStatus { watching, notice } = answer else {
        unreachable!()
    };
    let notice = notice.unwrap();
    assert!(watching);
    assert_eq!((&*notice.name, notice.used), ("chrome.exe", 100));
    assert!(!notice.blocked, "there is no firewall");
    let seen = Command::QuotaSeen {
        name: "chrome.exe".into(),
    };
    let quiet = Event::QuotaStatus {
        watching: true,
        notice: None,
    };
    assert_eq!(engine.handle(seen), [quiet]);
    for wrong in [
        set("a.exe", quota(0, false)),
        set("Windows Update (svchost.exe)", quota(1, true)),
    ] {
        let answer = engine.handle(wrong).remove(0);
        assert!(
            matches!(
                &answer,
                Event::Error {
                    code: ErrorCode::BadRequest,
                    ..
                }
            ),
            "{answer:?}"
        );
    }

    let mut monitor = monitor_with(BASIC);
    let refused = monitor.set_quota("a.exe", Some(quota(1, false)));
    assert!(matches!(
        refused,
        Err(Event::Error {
            code: ErrorCode::Unavailable,
            ..
        })
    ));
}

fn past(days: u32, back: u32, by: By) -> Query {
    Query {
        past: Some(Past { days, back, by }),
        traffic: None,
        ..query(View::History)
    }
}

/// What it finds without reading any disk.
fn found(monitor: &Monitor, query: &Query) -> Found {
    let past = query.past.unwrap();
    let want = monitor.history_wanted(past);
    let found = monitor.find_history(&Shelf::default(), &want, past.by, query);
    found.unwrap_or_else(|error| panic!("{error:?}"))
}

/// Name, place, port, whether it is this machine's, connections, received and sent.
type Trip<'a> = (
    Option<&'a str>,
    Option<&'a str>,
    Option<u16>,
    bool,
    u32,
    u64,
    u64,
);

fn trips(found: &Found) -> Vec<Trip<'_>> {
    let trip = |row| {
        let row: &HistoryRow = row;
        let (name, host) = (row.name.as_deref(), row.host.as_deref());
        let (down, up) = (row.down_bytes, row.up_bytes);
        (name, host, row.port, row.inbound, row.connections, down, up)
    };
    found.rows.iter().map(trip).collect()
}

#[test]
fn the_history_says_who_connected_where() {
    let mut monitor = monitor_with(FULL);
    monitor.count_usage(100);
    monitor.apply(resolved(10, "example.com"), 1_000);
    monitor.apply(traffic(10, WIFI, WEB, 300), 1_000);
    monitor.tick(1_000);
    monitor.note_history(14, 1_000, false);
    // The same connection, an hour later: it is not another one.
    monitor.apply(traffic(10, WIFI, WEB, 200), 2_000);
    monitor.note_history(15, 2_000, false);
    monitor.note_history(15, 2_000, false);
    let all = found(&monitor, &past(1, 0, By::Connection));
    let chrome = Some("chrome.exe");
    let expected = (chrome, Some("example.com"), Some(443), false, 1, 500, 0);
    assert_eq!(trips(&all), [expected]);
    assert_eq!((all.bars[14], all.bars[15]), ((300, 0), (200, 0)));
    assert_eq!((all.bars.len(), all.first_day), (24, 100));
    assert_eq!((all.rows[0].last_day, all.rows[0].last_hour), (100, 15));
    // Yesterday there was nothing.
    assert!(found(&monitor, &past(1, 1, By::Connection)).rows.is_empty());
}

#[test]
fn a_connection_waits_for_its_name_but_not_forever() {
    let mut monitor = monitor_with(FULL);
    monitor.count_usage(100);
    let hosts = |monitor: &Monitor| {
        let found = found(monitor, &past(1, 0, By::Destination));
        found
            .rows
            .iter()
            .filter_map(|row| row.host.clone())
            .collect::<Vec<_>>()
    };
    monitor.apply(traffic(10, WIFI, WEB, 300), 1_000);
    monitor.note_history(15, 1_500, false);
    assert!(hosts(&monitor).is_empty());
    monitor.note_history(15, 12_000, false);
    assert_eq!(hosts(&monitor), [addr(WEB).ip().to_string()]);
    // Neither does the one that is over, nor any when closing the program.
    let other = "9.9.9.9:443";
    monitor.apply(traffic(10, WIFI, other, 300), 12_000);
    monitor.note_history(15, 12_000, true);
    assert!(hosts(&monitor).contains(&"9.9.9.9".to_string()));
}

#[test]
fn what_others_open_goes_by_the_port_of_this_machine() {
    let mut monitor = monitor_with(FULL);
    monitor.count_usage(100);
    let listening = Socket {
        proto: Proto::Tcp,
        local: addr("0.0.0.0:3389"),
        remote: None,
        state: Some(TcpState::Listen),
        pid: Some(4),
        opened_ms: None,
    };
    monitor.set_sockets(&[listening], 1_000);
    let here = "192.168.1.10:3389";
    monitor.apply(traffic(4, here, "192.168.1.20:40000", 10), 1_000);
    monitor.apply(traffic(4, here, "192.168.1.20:40001", 10), 1_000);
    monitor.note_history(15, 1_000, true);
    let all = found(&monitor, &past(1, 0, By::Connection));
    let expected = (
        Some("System"),
        Some("192.168.1.20"),
        Some(3389),
        true,
        2,
        20,
        0,
    );
    assert_eq!(trips(&all), [expected]);
}

#[test]
fn neither_what_is_inside_nor_the_ignored_nor_when_it_is_off() {
    let mut monitor = monitor_with(FULL);
    monitor.count_usage(100);
    monitor.ignore("lightway.exe", true).unwrap();
    monitor.apply(traffic(20, WIFI, WEB, 300), 1_000);
    monitor.apply(traffic(10, "127.0.0.1:5000", "127.0.0.1:80", 300), 1_000);
    monitor.note_history(15, 1_000, true);
    monitor.keep_history(false).unwrap();
    monitor.apply(traffic(10, WIFI, "9.9.9.9:443", 300), 1_000);
    monitor.note_history(15, 1_000, true);
    assert!(found(&monitor, &past(1, 0, By::Connection)).rows.is_empty());
    // What went on meanwhile does not come back.
    monitor.keep_history(true).unwrap();
    monitor.apply(traffic(10, WIFI, "9.9.9.9:443", 5), 1_000);
    monitor.note_history(15, 1_000, true);
    let all = found(&monitor, &past(1, 0, By::Application));
    assert_eq!(
        trips(&all),
        [(Some("chrome.exe"), None, None, false, 0, 5, 0)]
    );
    assert!(monitor_with(BASIC).keep_history(false).is_err());
}

fn route(name: &str, host: &str, port: u16) -> Route {
    Route {
        name: name.into(),
        host: host.into(),
        port,
        inbound: false,
        proto: Proto::Tcp,
        country: None,
    }
}

fn day(rows: &[(u8, &str, &str, u16, u64)]) -> Day {
    let mut day = Day::default();
    for &(hour, name, host, port, down) in rows {
        let sum = Sum {
            down,
            up: 1,
            connections: 1,
        };
        day.add(hour, route(name, host, port), sum);
    }
    day
}

/// The engine with these days on the disk, once it has read them.
fn history(disk: &Disk, query: &Query) -> (Vec<HistoryRow>, Vec<(u64, u64)>, u32) {
    let system = FakeSystem(mpsc::channel().0, Session::Fine);
    let mut engine = Engine::with_monitor(Box::new(Counting(system, disk.clone())));
    let limit = Instant::now() + Duration::from_secs(10);
    loop {
        match engine.handle(Command::Query(query.clone())).remove(0) {
            Event::HistoryRows {
                rows,
                bars,
                first_day,
                loading: false,
                ..
            } if first_day > 0 => {
                return (rows, bars, first_day);
            }
            Event::HistoryRows { .. } => assert!(Instant::now() < limit, "it never comes"),
            other => panic!("{other:?}"),
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn the_history_of_other_days_is_read_added_up_and_searched() {
    let disk = Disk::default();
    let days = [
        (
            995,
            day(&[
                (3, "a.exe", "one.com", 443, 10),
                (9, "a.exe", "one.com", 443, 20),
            ]),
        ),
        (
            997,
            day(&[
                (1, "a.exe", "two.com", 80, 100),
                (2, "b.exe", "one.com", 443, 7),
            ]),
        ),
        (990, day(&[(1, "old.exe", "old.com", 1, 1)])),
    ];
    *disk.days.lock().unwrap() = BTreeMap::from(days);
    // From 994 to 998.
    let week = |by, filter: &str| Query {
        filter: filter.into(),
        sort: Some(Sort {
            column: Column::Total,
            desc: true,
        }),
        ..past(5, 2, by)
    };
    let (rows, bars, first) = history(&disk, &week(By::Application, ""));
    let names: Vec<_> = rows
        .iter()
        .map(|row| (row.name.as_deref(), row.down_bytes))
        .collect();
    assert_eq!(names, [(Some("a.exe"), 130), (Some("b.exe"), 7)]);
    assert_eq!((rows[0].last_day, rows[0].last_hour), (997, 1));
    assert_eq!(first, 994);
    assert_eq!(bars, [(0, 0), (30, 2), (0, 0), (107, 2), (0, 0)]);
    // The search goes before adding up: also in the bars.
    let (rows, bars, _) = history(&disk, &week(By::Destination, "A.EXE 443"));
    let hosts: Vec<_> = rows
        .iter()
        .map(|row| (row.host.as_deref(), row.connections))
        .collect();
    assert_eq!(hosts, [(Some("one.com"), 2)]);
    assert_eq!(bars[1..4], [(30, 2), (0, 0), (0, 0)]);
    let (_, bars, _) = history(&disk, &week(By::Application, "site:one -program:a.exe"));
    assert_eq!(bars[1..4], [(0, 0), (0, 0), (7, 1)]);
    let (_, bars, _) = history(&disk, &week(By::Application, "port:80"));
    assert_eq!(bars[1..4], [(0, 0), (0, 0), (100, 1)]);
}

#[test]
fn the_history_survives_closing_and_can_be_deleted() {
    let total = |disk: &Disk| {
        let day = disk
            .days
            .lock()
            .unwrap()
            .get(&TODAY)
            .cloned()
            .unwrap_or_default();
        let mut journal = Journal::default();
        journal.merge(TODAY, day);
        let today = past(1, 0, By::Application);
        let want = journal.want(today.past.unwrap(), TODAY);
        let found = journal.find(
            &Shelf::default(),
            &want,
            By::Application,
            &today,
            |_| None,
            &[],
        );
        found
            .ok()
            .and_then(|found| Some(found.rows.first()?.down_bytes))
    };
    let start = |disk: &Disk| {
        let system = FakeSystem(mpsc::channel().0, Session::Fine);
        Engine::with_monitor(Box::new(Counting(system, disk.clone())))
    };
    let mut disk = Disk::default();
    let old = day(&[(1, "chrome.exe", "one.com", 443, 50)]);
    for day in TODAY - 364..=TODAY {
        disk.days.lock().unwrap().insert(day, old.clone());
    }
    drop(start(&disk));
    // 364 days are kept, with today.
    let kept: Vec<_> = (TODAY - 363..=TODAY).collect();
    assert_eq!(disk.days().unwrap(), kept);
    assert_eq!(total(&disk), Some(150));
    disk.broken = Some(io::ErrorKind::ResourceBusy);
    drop(start(&disk));
    assert_eq!(
        total(&disk),
        Some(150),
        "what cannot be read is not overwritten"
    );
    disk.broken = None;

    let mut engine = start(&disk);
    let limit = Instant::now() + Duration::from_secs(10);
    while history_total(&mut engine) != Some(250) {
        assert!(Instant::now() < limit);
        std::thread::sleep(Duration::from_millis(5));
    }
    let done = engine.handle(Command::ClearHistory).remove(0);
    assert!(matches!(done, Event::QuotaStatus { .. }), "{done:?}");
    assert_eq!(history_total(&mut engine), None);
    drop(engine);
    assert!(disk.days().unwrap().is_empty());
}

/// It may jump years ahead for a while: everything would look too old.
#[test]
fn a_clock_that_is_wrong_deletes_no_history() {
    let disk = Disk::default();
    let old = day(&[(1, "chrome.exe", "one.com", 443, 50)]);
    // One is from another time it was wrong.
    for day in [1, 2, 3, TODAY + 1] {
        disk.days.lock().unwrap().insert(day, old.clone());
    }
    let system = FakeSystem(mpsc::channel().0, Session::Fine);
    drop(Engine::with_monitor(Box::new(Counting(
        system,
        disk.clone(),
    ))));
    assert_eq!(disk.days().unwrap(), [1, 2, 3, TODAY, TODAY + 1]);
}

fn history_total(engine: &mut Engine) -> Option<u64> {
    match engine
        .handle(Command::Query(past(1, 0, By::Application)))
        .remove(0)
    {
        Event::HistoryRows { rows, .. } => Some(rows.first()?.down_bytes),
        other => panic!("{other:?}"),
    }
}

#[test]
fn midnight_starts_another_day_and_the_oldest_goes() {
    let mut journal = Journal::default();
    journal.add(100, 23, route("a.exe", "one.com", 443), Sum::default());
    journal.add(101, 0, route("a.exe", "one.com", 443), Sum::default());
    assert_eq!(journal.pending(), [(100, false), (101, false)]);
    for day in [100, 101] {
        journal.merge(day, Day::default());
        let rows = journal.rows(day);
        journal.saved(day, &rows, 101);
    }
    assert!(journal.pending().is_empty());
    // Only today's stays in memory: the other is read from the disk.
    assert_eq!(journal.rows(100), Day::default());
    assert_ne!(journal.rows(101), Day::default());
}

#[test]
fn a_day_with_too_many_places_adds_up_the_rest() {
    let mut day = Day::default();
    let sum = Sum {
        down: 1,
        up: 0,
        connections: 1,
    };
    for n in 0..30_000 {
        day.add(15, route("scan.exe", &n.to_string(), 80), sum);
    }
    let mut journal = Journal::default();
    journal.merge(100, day);
    let query = past(1, 0, By::Connection);
    let want = journal.want(query.past.unwrap(), 100);
    let found = journal.find(
        &Shelf::default(),
        &want,
        By::Connection,
        &query,
        |_| None,
        &[],
    );
    let found = found.unwrap_or_else(|error| panic!("{error:?}"));
    assert_eq!(found.rows.len(), 20_000);
    assert_eq!(
        (found.rows[0].host.as_deref(), found.rows[0].down_bytes),
        (Some(""), 10_001)
    );
    assert_eq!(found.bars[15], (30_000, 0));
}

/// A fake system with a single process.
struct FakeSystem(#[allow(dead_code)] mpsc::Sender<()>, Session);

/// How it goes with measuring. Starting it again always works.
#[derive(Clone, Copy, PartialEq)]
enum Session {
    Fine,
    Refused(BasicReason),
    /// It starts, and then Windows ends it.
    Short,
    Ended,
}

impl SystemSource for FakeSystem {
    fn start(&mut self, _: EventSink) -> Coverage {
        match std::mem::replace(&mut self.1, Session::Fine) {
            Session::Refused(reason) => Coverage {
                level: Level::Basic,
                reason: Some(reason),
            },
            Session::Short => {
                self.1 = Session::Ended;
                FULL
            }
            _ => FULL,
        }
    }
    fn processes(&mut self) -> io::Result<Vec<ProcessInfo>> {
        Ok(vec![info(10, "chrome.exe", 0)])
    }
    fn sockets(&mut self) -> io::Result<Vec<Socket>> {
        let listening = |port| Socket {
            proto: Proto::Tcp,
            local: SocketAddr::from(([127, 0, 0, 1], port)),
            remote: None,
            state: Some(TcpState::Listen),
            pid: Some(10),
            opened_ms: None,
        };
        Ok(vec![listening(8080), listening(9000)])
    }
    fn adapters(&mut self) -> io::Result<Vec<Adapter>> {
        Ok(vec![Adapter {
            id: "wifi".into(),
            name: "Wi-Fi".into(),
            addresses: vec![addr(WIFI).ip()],
            default_route: true,
            ..Adapter::default()
        }])
    }
    fn proxies(&mut self) -> io::Result<Vec<ProxySetting>> {
        Ok(vec![])
    }
    fn counters(&mut self) -> io::Result<Counters> {
        Ok(Counters::new())
    }
    fn services(&mut self) -> io::Result<HashMap<u32, Vec<String>>> {
        Ok(HashMap::from([(10, vec!["Cliente DNS".into()])]))
    }
    fn names(&mut self) -> io::Result<HashMap<std::net::IpAddr, String>> {
        Ok(HashMap::new())
    }
    fn tcp_stats(&mut self, flows: &[(SocketAddr, SocketAddr)]) -> Vec<Option<TcpStats>> {
        vec![None; flows.len()]
    }
    fn lost_events(&self) -> Option<u64> {
        (self.1 != Session::Ended).then_some(3)
    }
    fn day(&self) -> u32 {
        100
    }
    fn hour(&self) -> u8 {
        15
    }
    fn archive(&self) -> Arc<dyn Archive> {
        Arc::new(Disk::default())
    }
    fn load_usage(&self) -> io::Result<Usage> {
        Ok(Usage::default())
    }
    fn save_usage(&self, _: &Usage) -> io::Result<()> {
        Ok(())
    }
    fn verifier(&self) -> Verifier {
        Arc::new(|_| Signature {
            status: SignatureStatus::Unsigned,
            signer: None,
        })
    }
    fn probe(&self) -> Arc<dyn Probe> {
        Arc::new(FakeProbe)
    }
}

/// The proxy is the program on 8080, and Windows excludes port 50000.
struct FakeProbe;

/// How long a slow disk takes to answer.
const SLOW: Duration = Duration::from_secs(1);

impl Probe for FakeProbe {
    fn proxies_for(&self, url: &str) -> io::Result<Vec<String>> {
        match url {
            "https://direct.example" => Ok(vec![]),
            "https://web.example" => Ok(vec!["http://127.0.0.1:8080/".into()]),
            _ => Err(io::Error::other("not an address")),
        }
    }
    fn speaks(&self, port: u16) -> Vec<ProxyProtocol> {
        match port {
            8080 => vec![ProxyProtocol::Http],
            _ => vec![],
        }
    }
    fn listen(&self, proto: Proto, port: u16) -> io::Result<()> {
        match (proto, port) {
            (Proto::Tcp, 50_000) => Err(io::ErrorKind::PermissionDenied.into()),
            (Proto::Tcp, 50_001) => Err(io::ErrorKind::AddrInUse.into()),
            _ => Ok(()),
        }
    }
    fn reserved_urls(&self) -> Vec<String> {
        ["http://+:8080/app/", "https://[::]:443/", "http://*:80/"]
            .map(String::from)
            .to_vec()
    }
    fn sockets(&self) -> io::Result<Vec<Socket>> {
        Ok(vec![Socket {
            proto: Proto::Udp,
            local: addr("0.0.0.0:5000"),
            remote: None,
            state: None,
            pid: Some(10),
            opened_ms: None,
        }])
    }
    fn close(&self, _: SocketAddrV4, remote: SocketAddrV4) -> io::Result<()> {
        match SocketAddr::V4(remote) == addr(WEB) {
            true => Err(io::Error::other("access denied")),
            false => Ok(()),
        }
    }
    fn free_space(&self, folder: &Path) -> io::Result<u64> {
        if folder.ends_with("slow") {
            std::thread::sleep(SLOW);
        }
        match folder.ends_with("full") {
            true => Ok(0),
            false => Ok(u64::MAX),
        }
    }
    fn can_capture(&self) -> CaptureMeans {
        CaptureMeans::Windows
    }
    fn capture(&self, adapter: &str, filter: &str) -> io::Result<Box<dyn PacketSource>> {
        match adapter {
            _ if filter == "nonsense" => {
                Err(io::Error::new(io::ErrorKind::InvalidInput, "syntax error"))
            }
            "wifi" => Ok(Box::new(FakeWire(0))),
            "download" => {
                // What came while nobody was capturing.
                DOWNLOADED.fetch_add(1_000, Ordering::Relaxed);
                Ok(Box::new(FakeDownload))
            }
            "busy" => Err(io::ErrorKind::ResourceBusy.into()),
            _ => Err(io::Error::other("no such adapter")),
        }
    }
}

/// A UDP packet from this machine every few milliseconds. One is lost for each that comes.
struct FakeWire(u64);

impl PacketSource for FakeWire {
    fn link_type(&self) -> LinkType {
        LinkType::RawIp
    }
    fn next_packet(&mut self) -> Result<Option<RawPacket>, SourceError> {
        std::thread::sleep(Duration::from_millis(2));
        self.0 += 1;
        let mut data = vec![0x45, 0, 0, 30, 0, 0, 0, 0, 64, 17, 0, 0];
        data.extend([192, 168, 1, 10, 1, 2, 3, 4]); // WIFI
        data.extend([0x13, 0x88, 0x17, 0x70, 0, 10, 0, 0, b'h', b'i']);
        Ok(Some(RawPacket {
            ts_us: self.0,
            orig_len: 30,
            data,
        }))
    }
    fn missed(&self) -> u64 {
        self.0
    }
}

static DOWNLOADED: AtomicU32 = AtomicU32::new(0);

/// A connection that goes well, and goes on although it is not captured.
struct FakeDownload;

impl PacketSource for FakeDownload {
    fn link_type(&self) -> LinkType {
        LinkType::RawIp
    }
    fn next_packet(&mut self) -> Result<Option<RawPacket>, SourceError> {
        std::thread::sleep(Duration::from_millis(2));
        let sequence = DOWNLOADED.fetch_add(2, Ordering::Relaxed);
        let mut data = vec![0x45, 0, 0, 42, 0, 0, 0, 0, 64, 6, 0, 0];
        data.extend([1, 2, 3, 4, 192, 168, 1, 10]); // WIFI
        data.extend([0x01, 0xbb, 0x13, 0x88]);
        data.extend(sequence.to_be_bytes());
        data.extend([0, 0, 0, 1, 0x50, 0x10, 1, 0, 0, 0, 0, 0, b'h', b'i']);
        Ok(Some(RawPacket {
            ts_us: sequence.into(),
            orig_len: 42,
            data,
        }))
    }
}

/// Repeats the question until the answer is the expected one.
fn wait_for(engine: &mut Engine, command: &Command, expected: impl Fn(&Event) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let event = engine.handle(command.clone()).remove(0);
        if expected(&event) {
            break;
        }
        assert!(Instant::now() < deadline, "{event:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn says_which_proxy_an_address_would_use() {
    let mut engine = Engine::with_monitor(Box::new(FakeSystem(mpsc::channel().0, Session::Fine)));
    for (written, answer) in [
        ("direct.example", ProxyAnswer::Direct),
        (
            "https://web.example",
            ProxyAnswer::Through(vec!["http://127.0.0.1:8080/".into()]),
        ),
        ("what?", ProxyAnswer::Failed),
    ] {
        let url = written.into();
        engine.handle(Command::ProxyFor { url });
        wait_for(&mut engine, &Command::Network, |event| {
            let Event::Network(status) = event else {
                panic!("{event:?}")
            };
            let lookup = status.lookup.as_ref().unwrap();
            assert!(lookup.url.starts_with("https://"));
            lookup.answer.as_ref() == Some(&answer)
        });
    }
}

#[test]
fn finds_the_proxies_of_this_machine() {
    let mut engine = Engine::with_monitor(Box::new(FakeSystem(mpsc::channel().0, Session::Fine)));
    let ports = Command::Query(query(View::Ports));
    wait_for(&mut engine, &ports, |event| {
        matches!(event, Event::PortRows { total: 2, .. })
    });
    engine.handle(Command::FindProxies);
    wait_for(&mut engine, &Command::Network, |event| {
        let Event::Network(status) = event else {
            panic!("{event:?}")
        };
        let scan = status.scan.as_ref().unwrap();
        let found = scan.found.iter().map(|proxy| {
            let name = proxy.process_name.as_deref();
            (proxy.port, name, proxy.speaks.clone())
        });
        let expected = (8080, Some("chrome.exe"), vec![ProxyProtocol::Http]);
        scan.done && found.collect::<Vec<_>>() == [expected]
    });
}

#[test]
fn a_route_is_measured_until_it_is_stopped() {
    let mut engine = Engine::with_monitor(Box::new(FakeSystem(mpsc::channel().0, Session::Fine)));
    let route = |event: &Event| match event {
        Event::Network(status) => status.route.clone(),
        _ => panic!("{event:?}"),
    };
    let target = "10.0.0.4".into();
    engine.handle(Command::Trace { target });
    let sent = |event: &Event| route(event).unwrap().hops.first().map_or(0, |hop| hop.sent);
    wait_for(&mut engine, &Command::Network, |event| sent(event) > 0);
    let stopped = route(&engine.handle(Command::StopTrace).remove(0)).unwrap();
    assert!(!stopped.running && stopped.by_port);
    std::thread::sleep(Duration::from_millis(1100));
    let after = route(&engine.handle(Command::Network).remove(0)).unwrap();
    assert_eq!(after, stopped, "it goes no further");

    // The other two end by themselves, whatever comes of them.
    engine.handle(Command::CheckNetwork);
    engine.handle(Command::FindWifi);
    wait_for(&mut engine, &Command::Network, |event| {
        let Event::Network(status) = event else {
            panic!("{event:?}")
        };
        status.check.as_ref().is_some_and(|check| check.done)
            && status.nearby == Some(Nearby::Failed)
    });
}

#[test]
fn only_an_open_tcp_connection_over_ipv4_is_closed() {
    let system = FakeSystem(mpsc::channel().0, Session::Fine);
    let disk = Disk {
        more: true,
        ..Disk::default()
    };
    let mut engine = Engine::with_monitor(Box::new(Counting(system, disk)));
    let all = Command::Query(query(View::Connections));
    let mut rows = Vec::new();
    wait_for(&mut engine, &all, |event| {
        matches!(event, Event::ConnectionRows { total: 4, .. })
    });
    if let Event::ConnectionRows { rows: found, .. } = engine.handle(all).remove(0) {
        rows = found;
    }
    let mut close = |remote: &str| {
        let row = rows.iter().find(|row| row.remote.ip == remote);
        let id = row.map_or(999, |row| row.id);
        match engine.handle(Command::CloseConnection { id }).remove(0) {
            Event::ConnectionClosed => None,
            Event::Error { code, .. } => Some(code),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(close("203.0.113.9"), None);
    assert_eq!(
        close("93.184.216.34"),
        Some(ErrorCode::Io),
        "Windows refused"
    );
    for other in ["2001:db8::1", "8.8.8.8", "nowhere"] {
        assert_eq!(close(other), Some(ErrorCode::NotFound), "{other}");
    }
}

#[test]
fn says_why_a_port_cannot_be_used() {
    let mut engine = Engine::with_monitor(Box::new(FakeSystem(mpsc::channel().0, Session::Fine)));
    let services = Command::Query(query(View::Processes));
    wait_for(
        &mut engine,
        &services,
        |event| matches!(event, Event::ProcessRows { rows, .. } if rows.first().is_some_and(|row| !row.services.is_empty())),
    );
    let url = |url: &str| vec![url.to_string()];
    for (port, tcp, reserved) in [
        (
            8080,
            PortUse::Taken(vec!["chrome.exe (Cliente DNS)".into()]),
            url("http://+:8080/app/"),
        ),
        (443, PortUse::Free, url("https://[::]:443/")),
        (80, PortUse::Free, url("http://*:80/")),
        (50_000, PortUse::Excluded, vec![]),
        (50_001, PortUse::Taken(vec![]), vec![]),
        (3_000, PortUse::Free, vec![]),
    ] {
        let expected = Event::PortCheck {
            port,
            tcp,
            udp: PortUse::Free,
            reserved,
        };
        assert_eq!(engine.handle(Command::PortCheck { port }), [expected]);
    }
}

fn capture(engine: &mut Engine, command: CaptureCommand) -> CaptureStatus {
    capture_event(engine, Command::Capture(command))
}

fn capture_event(engine: &mut Engine, command: Command) -> CaptureStatus {
    match engine.handle(command).remove(0) {
        Event::Capture(status) => status,
        other => panic!("{other:?}"),
    }
}

/// And waits until everything is written.
fn stop(engine: &mut Engine) -> CaptureStatus {
    capture(engine, CaptureCommand::Stop);
    let ended = |event: &Event| matches!(event, Event::Capture(status) if !status.running);
    wait_for(engine, &Command::CaptureStatus, ended);
    capture_event(engine, Command::CaptureStatus)
}

#[test]
fn captures_packets_and_says_whose_they_are() {
    let mut engine = Engine::with_monitor(Box::new(FakeSystem(mpsc::channel().0, Session::Fine)));
    let adapters = vec![CaptureAdapter {
        id: "wifi".into(),
        name: Some("Wi-Fi".into()),
        default_route: true,
    }];
    wait_for(&mut engine, &Command::CaptureStatus, |event| {
        let ready = CaptureStatus {
            means: CaptureMeans::Windows,
            adapters: adapters.clone(),
            ..CaptureStatus::default()
        };
        *event == Event::Capture(ready)
    });
    let start = |adapter: &str| CaptureCommand::Start {
        adapter: adapter.into(),
        filter: String::new(),
        keep: None,
    };
    assert!(capture(&mut engine, start("wifi")).running);
    let packets = Command::Query(query(View::Packets));
    wait_for(&mut engine, &packets, |event| {
        matches!(event, Event::PacketRows { rows, .. } if rows.first().is_some_and(|row| {
            row.process == Some(key(10)) && row.process_name.as_deref() == Some("chrome.exe")
        }))
    });

    let stopped = stop(&mut engine);
    assert!(!stopped.running && stopped.packets > 0 && stopped.problem.is_none());
    assert_eq!(stopped.missed, u64::from(stopped.packets));
    assert_eq!(stopped.adapter.as_deref(), Some("wifi"));
    std::thread::sleep(Duration::from_millis(80));
    let later = stop(&mut engine);
    assert_eq!(later.packets, stopped.packets);

    // It goes on after what there was.
    capture(&mut engine, start("wifi"));
    wait_for(
        &mut engine,
        &Command::CaptureStatus,
        |event| matches!(event, Event::Capture(status) if status.packets > stopped.packets),
    );
    stop(&mut engine);
    let empty = capture(&mut engine, CaptureCommand::Clear);
    assert_eq!((empty.packets, empty.missed), (0, 0));

    capture(&mut engine, start("gone"));
    wait_for(
        &mut engine,
        &Command::CaptureStatus,
        |event| matches!(event, Event::Capture(status) if !status.running && !status.bad_filter && status.problem.as_deref() == Some("no such adapter")),
    );
    capture(&mut engine, start("busy"));
    wait_for(
        &mut engine,
        &Command::CaptureStatus,
        |event| matches!(event, Event::Capture(status) if !status.running && status.busy),
    );
    let filtered = CaptureCommand::Start {
        adapter: "wifi".into(),
        filter: "nonsense".into(),
        keep: None,
    };
    capture(&mut engine, filtered);
    wait_for(
        &mut engine,
        &Command::CaptureStatus,
        |event| matches!(event, Event::Capture(status) if !status.running && status.bad_filter && status.problem.as_deref() == Some("syntax error")),
    );
}

#[test]
fn a_long_capture_ends_on_disk_and_a_full_one_goes_on_in_memory() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("full")).unwrap();
    let mut engine = Engine::with_monitor(Box::new(FakeSystem(mpsc::channel().0, Session::Fine)));
    let mut long = |name: &str| {
        let start = CaptureCommand::Start {
            adapter: "wifi".into(),
            filter: String::new(),
            keep: Some(Keep {
                start: dir.path().join(name).to_string_lossy().into_owned(),
                most_bytes: 1 << 30,
            }),
        };
        capture(&mut engine, start);
        let some = |event: &Event| matches!(event, Event::Capture(status) if status.packets > 2);
        wait_for(&mut engine, &Command::CaptureStatus, some);
        let Event::Capture(during) = engine.handle(Command::CaptureStatus).remove(0) else {
            panic!()
        };
        (during, stop(&mut engine))
    };
    let (during, after) = long("a");
    // Stopping saves it: there is nothing to warn about.
    assert!(during.running && !during.unsaved && during.disk.is_some());
    assert!(!after.running && !after.unsaved && after.packets > 2);
    let path = dir.path().join("a-part0001.pcapng");
    let file = after.file.unwrap();
    assert_eq!(Path::new(&file.path), path);
    assert_eq!((file.before, file.after, file.short), (None, None, None));
    assert_eq!(after.disk.unwrap().bytes, path.metadata().unwrap().len());

    let (during, after) = long(r"full\a");
    for status in [during, after] {
        assert!(status.unsaved && status.file.is_none() && status.packets > 2);
        let disk = status.disk.unwrap();
        assert!(disk.full && disk.problem.is_some());
    }
}

#[test]
fn a_slow_disk_keeps_nobody_waiting_and_clearing_loses_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("slow");
    std::fs::create_dir(&folder).unwrap();
    let mut engine = Engine::with_monitor(Box::new(FakeSystem(mpsc::channel().0, Session::Fine)));
    let start = CaptureCommand::Start {
        adapter: "wifi".into(),
        filter: String::new(),
        keep: Some(Keep {
            start: folder.join("a").to_string_lossy().into_owned(),
            most_bytes: 1 << 30,
        }),
    };
    capture(&mut engine, start);
    let some = |event: &Event| matches!(event, Event::Capture(status) if status.packets > 2);
    wait_for(&mut engine, &Command::CaptureStatus, some);
    capture(&mut engine, CaptureCommand::Clear);
    wait_for(&mut engine, &Command::CaptureStatus, some);

    let asked = Instant::now();
    let stopping = capture(&mut engine, CaptureCommand::Stop);
    assert_eq!(engine.handle(Command::Query(query(View::Packets))).len(), 1);
    assert!(asked.elapsed() < SLOW, "{:?}", asked.elapsed());
    assert!(stopping.running && stopping.stopping && !stopping.unsaved);

    let after = stop(&mut engine);
    assert!(!after.stopping && !after.unsaved && after.packets > 2);
    assert!(after.file.unwrap().path.ends_with("a-part0002.pcapng"));
    // The wire numbers them: they are all there, once and in order.
    let mut times = Vec::new();
    for number in 1..=2 {
        let path = folder.join(format!("a-part000{number}.pcapng"));
        let mut part = PcapFileSource::open(&path).unwrap();
        while let Some(saved) = part.next_saved().unwrap() {
            times.push(saved.raw.ts_us);
        }
    }
    assert!(times.len() as u32 > after.packets);
    assert_eq!(times, (1..=times.len() as u64).collect::<Vec<_>>());
}

#[test]
fn what_came_between_two_captures_was_not_lost() {
    let mut engine = Engine::with_monitor(Box::new(FakeSystem(mpsc::channel().0, Session::Fine)));
    let mut before = 0;
    for _ in 0..2 {
        let start = CaptureCommand::Start {
            adapter: "download".into(),
            filter: String::new(),
            keep: None,
        };
        capture(&mut engine, start);
        wait_for(
            &mut engine,
            &Command::CaptureStatus,
            |event| matches!(event, Event::Capture(status) if status.packets > before + 2),
        );
        before = stop(&mut engine).packets;
    }
    let all = Query {
        limit: 500,
        ..query(View::Packets)
    };
    let packets = engine.handle(Command::Query(all));
    let [Event::PacketRows { total, rows, .. }] = &packets[..] else {
        panic!("{packets:?}")
    };
    assert_eq!(*total, before);
    assert!(rows.iter().all(|row| row.issue.is_none()), "{rows:?}");
}

#[test]
fn finds_the_owner_of_the_traffic() {
    let mut monitor = monitor_with(FULL);
    let socket = |proto, local: &str, remote: Option<&str>, pid| Socket {
        proto,
        local: addr(local),
        remote: remote.map(addr),
        state: None,
        pid: Some(pid),
        opened_ms: None,
    };
    let sockets = [
        socket(Proto::Tcp, WIFI, Some(WEB), 10),
        socket(Proto::Udp, "0.0.0.0:5000", None, 4),
        socket(Proto::Udp, "192.168.1.10:5000", None, 20),
        socket(Proto::Udp, "0.0.0.0:5353", None, 10),
        socket(Proto::Udp, "[::]:5353", None, 4),
        socket(Proto::Udp, "[::]:6000", None, 1),
    ];
    let owner = |monitor: &Monitor, proto, local: &str| {
        monitor.owner((proto, addr(local), addr(WEB)), &sockets)
    };
    for (proto, local, pid) in [
        (Proto::Tcp, WIFI, Some(10)),
        (Proto::Tcp, "192.168.1.10:50001", None),
        // The one that says the address goes before the one that takes any.
        (Proto::Udp, "192.168.1.10:5000", Some(20)),
        (Proto::Udp, VPN, None),
        (Proto::Udp, "10.8.0.2:5000", Some(4)),
        (Proto::Udp, "10.8.0.2:6000", Some(1)),
        // Two listen to what is sent to everyone.
        (Proto::Udp, "224.0.0.251:5353", None),
    ] {
        assert_eq!(owner(&monitor, proto, local), pid, "{proto:?} {local}");
    }
    // What was seen going through goes before who has the port.
    let event = SourceEvent::Traffic {
        proto: Proto::Udp,
        local: addr("10.8.0.2:5000"),
        remote: addr(WEB),
        pid: 10,
        received: false,
        bytes: 1,
    };
    monitor.apply(event, 1_000);
    assert_eq!(owner(&monitor, Proto::Udp, "10.8.0.2:5000"), Some(10));
    assert_eq!(monitor.program(10).unwrap().name, "chrome.exe");
    assert!(monitor.program(999).is_none());
}

#[test]
fn runner_feeds_and_stops() {
    let (alive, gone) = mpsc::channel();
    let mut engine = Engine::with_monitor(Box::new(FakeSystem(alive, Session::Fine)));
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
fn it_measures_as_soon_as_it_can() {
    // Another copy that was closing, or Windows not being ready.
    for reason in [BasicReason::AlreadyRunning, BasicReason::EtwFailed] {
        let system = FakeSystem(mpsc::channel().0, Session::Refused(reason));
        let mut engine = Engine::with_monitor(Box::new(system));
        wait_for(
            &mut engine,
            &Command::MonitorStatus,
            |event| matches!(event, Event::MonitorStatus { level, .. } if *level == Level::Full),
        );
    }
}

#[test]
fn a_session_that_ends_is_told_and_started_again() {
    let system = FakeSystem(mpsc::channel().0, Session::Short);
    let mut engine = Engine::with_monitor(Box::new(system));
    let failed = Some(BasicReason::EtwFailed);
    wait_for(
        &mut engine,
        &Command::MonitorStatus,
        |event| matches!(event, Event::MonitorStatus { reason, .. } if *reason == failed),
    );
    wait_for(
        &mut engine,
        &Command::MonitorStatus,
        |event| matches!(event, Event::MonitorStatus { level, lost_events: 3, .. } if *level == Level::Full),
    );
}

#[test]
fn export_gives_the_text() {
    let mut engine = Engine::with_monitor(Box::new(FakeSystem(mpsc::channel().0, Session::Fine)));
    let export = Command::ExportCsv {
        query: query(View::Processes),
        separator: ';',
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    let text = loop {
        match engine.handle(export.clone()).pop() {
            Some(Event::Csv { text, rows: 1 }) => break text,
            other => assert!(Instant::now() < deadline, "{other:?}"),
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(text.contains("chrome.exe;10;"));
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

#[test]
fn the_last_minute_of_the_whole_machine() {
    let mut monitor = monitor_with(FULL);
    let history = |monitor: &Monitor| match monitor.status() {
        Event::MonitorStatus { minute, .. } => minute,
        other => panic!("{other:?}"),
    };
    for second in 0..70_u64 {
        let read = HashMap::from([(1, (second * 1_000, second * 10))]);
        monitor.set_counters(read, second * 1_000);
    }
    assert_eq!(history(&monitor), vec![(1_000, 10); 60]);
    monitor.set_counters(Counters::default(), 70_000);
    assert_eq!(history(&monitor), vec![], "unknown, not zero");
}

#[test]
fn the_heaviest_of_the_last_minute_goes_first() {
    let mut monitor = monitor_with(FULL);
    monitor.apply(traffic(10, WIFI, WEB, 100), 1_500);
    monitor.apply(traffic(20, WIFI, "203.0.113.1:1194", 900), 1_500);
    monitor.tick(3_000);
    let names = |monitor: &Monitor| {
        let query = sorted(View::Processes, Column::Recent, true);
        let rows = processes(monitor, &query, 3_000).into_iter();
        rows.map(|row| row.name).take(2).collect::<Vec<_>>()
    };
    assert_eq!(names(&monitor), ["lightway.exe", "chrome.exe"]);
    // A minute later it no longer counts.
    monitor.tick(70_000);
    monitor.apply(traffic(10, WIFI, WEB, 1), 70_000);
    monitor.tick(71_500);
    assert_eq!(names(&monitor)[0], "chrome.exe");
}

#[test]
fn connections_by_where_they_lead() {
    let mut monitor = monitor_with(FULL);
    let expected = [
        ("93.184.216.34:443", Reach::Internet),
        ("[2606:4700::1111]:443", Reach::Internet),
        ("172.32.0.1:1", Reach::Internet),
        ("192.168.1.1:53", Reach::Lan),
        ("10.0.0.7:445", Reach::Lan),
        ("172.16.0.1:1", Reach::Lan),
        ("169.254.1.1:1", Reach::Lan),
        ("239.255.255.250:1900", Reach::Lan),
        ("255.255.255.255:67", Reach::Lan),
        ("[fe80::1]:1", Reach::Lan),
        ("[fd00::1]:1", Reach::Lan),
        ("[ff02::fb]:5353", Reach::Lan),
        ("127.0.0.1:9000", Reach::Machine),
    ];
    for (remote, reach) in expected {
        let local = if reach == Reach::Machine {
            "127.0.0.1:50000"
        } else {
            WIFI
        };
        monitor.apply(traffic(10, local, remote, 1), 1_500);
    }
    for reach in [Reach::Internet, Reach::Lan, Reach::Machine] {
        let query = Query {
            reach: Some(reach),
            ..query(View::Connections)
        };
        let rows = connections(&monitor, &query, 1_500).into_iter();
        let found: HashSet<_> = rows.map(|row| (row.remote.ip, row.remote.port)).collect();
        let wanted = expected.iter().filter(|(_, of)| *of == reach);
        let wanted = wanted.map(|(remote, _)| {
            let remote = addr(remote);
            (remote.ip().to_string(), remote.port())
        });
        assert_eq!(found, wanted.collect(), "{reach:?}");
    }
    assert_eq!(
        connections(&monitor, &query(View::Connections), 1_500).len(),
        expected.len()
    );
}

#[test]
fn a_port_is_one_row_per_program() {
    let mut monitor = monitor_with(FULL);
    let listen = |proto, local, pid| Socket {
        proto,
        local: addr(local),
        remote: None,
        state: None,
        pid: Some(pid),
        opened_ms: None,
    };
    let sockets = [
        listen(Proto::Tcp, "127.0.0.1:445", 4),
        listen(Proto::Tcp, "0.0.0.0:445", 4),
        listen(Proto::Tcp, "[::]:445", 4),
        listen(Proto::Udp, "0.0.0.0:445", 4),
        listen(Proto::Tcp, "127.0.0.1:445", 10),
    ];
    monitor.set_sockets(&sockets, 1_500);
    let rows = |now| {
        let rows = ports(&monitor, &query(View::Ports), now).into_iter();
        rows.map(|row| {
            (
                row.proto,
                row.process.unwrap().pid,
                row.addresses,
                row.exposure,
            )
        })
        .collect::<Vec<_>>()
    };
    let texts = |list: &[&str]| list.iter().map(|text| text.to_string()).collect::<Vec<_>>();
    let expected = [
        (
            Proto::Tcp,
            4,
            texts(&["0.0.0.0", "127.0.0.1", "::"]),
            Exposure::ExposedUnknown,
        ),
        (Proto::Tcp, 10, texts(&["127.0.0.1"]), Exposure::Local),
        (Proto::Udp, 4, texts(&["0.0.0.0"]), Exposure::ExposedUnknown),
    ];
    assert_eq!(rows(1_500), expected);
    let system = &processes(
        &monitor,
        &sorted(View::Processes, Column::Ports, true),
        1_500,
    )[0];
    assert_eq!((&*system.name, system.ports), ("System", 2));
    assert!(matches!(
        monitor.status(),
        Event::MonitorStatus { ports: 3, .. }
    ));

    // One of its addresses closes: the row goes on without it.
    monitor.set_sockets(&sockets[1..], 2_000);
    let query = Query {
        process: Some(key(4)),
        ..sorted(View::Ports, Column::Proto, false)
    };
    let row = &ports(&monitor, &query, 2_000)[0];
    assert_eq!(
        (&row.addresses, row.state),
        (&texts(&["0.0.0.0", "::"]), RowState::New)
    );
    monitor.set_sockets(&[], 2_500);
    let row = &ports(&monitor, &query, 2_500)[0];
    assert_eq!(row.state, RowState::Closed);
    assert_eq!(
        row.addresses,
        texts(&["0.0.0.0", "127.0.0.1", "::"]),
        "what it had"
    );
}

#[test]
fn svchost_is_known_by_its_services() {
    let mut monitor = monitor_with(FULL);
    monitor.apply(
        SourceEvent::ProcessStarted(info(30, "svchost.exe", 1)),
        1_200,
    );
    monitor.set_services(HashMap::from([(30, vec!["DNS Client".into()])]));
    let query = sorted(View::Processes, Column::Name, false);
    let rows = processes(&monitor, &query, 1_500).into_iter();
    let names: Vec<_> = rows.map(|row| row.name).collect();
    let place = |name| names.iter().position(|other| other == name).unwrap();
    assert!(
        place("svchost.exe") < place("explorer.exe"),
        "sorted as D: {names:?}"
    );
    let (csv, _) = monitor.csv(&query, ',', 1_500).unwrap();
    assert!(csv.contains("\nDNS Client (svchost.exe),"), "{csv}");
}

#[test]
fn opens_a_file_instead_of_what_there_was() {
    let mut engine = Engine::with_monitor(Box::new(FakeSystem(mpsc::channel().0, Session::Fine)));
    let start = CaptureCommand::Start {
        adapter: "wifi".into(),
        filter: String::new(),
        keep: None,
    };
    capture(&mut engine, start.clone());
    let some = |event: &Event| matches!(event, Event::Capture(status) if status.packets > 2);
    wait_for(&mut engine, &Command::CaptureStatus, some);
    let taken = stop(&mut engine);
    assert!(taken.unsaved);

    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
    let open = |name: &str| CaptureCommand::Open { path: path(name) };
    let whole = path("whole.pcapng");
    let rows = taken.packets;
    let mut saved = engine.handle(Command::SaveCapture {
        path: whole.clone(),
    });
    while saved == [Event::Saving] {
        saved = engine.handle(Command::CaptureSaved);
    }
    assert_eq!(saved, [Event::Exported { rows }]);
    // It is told once.
    let again = engine.handle(Command::CaptureSaved).remove(0);
    assert!(matches!(again, Event::Error { code, .. } if code == ErrorCode::NotFound));
    assert!(!stop(&mut engine).unsaved);
    let bytes = std::fs::read(&whole).unwrap();
    std::fs::write(path("cut.pcapng"), &bytes[..bytes.len() - 10]).unwrap();
    std::fs::write(path("other.pcapng"), "hello world").unwrap();

    // What cannot be opened takes nothing away.
    for (name, expected) in [
        ("other.pcapng", ErrorCode::BadFormat),
        ("missing.pcapng", ErrorCode::NotFound),
    ] {
        let answer = engine.handle(Command::Capture(open(name))).remove(0);
        assert!(matches!(answer, Event::Error { code, .. } if code == expected));
        let status = stop(&mut engine);
        assert_eq!((status.packets, status.file), (rows, None));
    }

    let read = |engine: &mut Engine, name: &str| {
        capture(engine, open(name));
        let done = |event: &Event| matches!(event, Event::Capture(status) if !status.running);
        wait_for(engine, &Command::CaptureStatus, done);
        let status = stop(engine);
        (status.packets, status.file.unwrap().short, status.unsaved)
    };
    assert_eq!(read(&mut engine, "whole.pcapng"), (rows, None, false));
    let short = Some(Short::Damaged);
    assert_eq!(read(&mut engine, "cut.pcapng"), (rows - 1, short, false));
    // Over itself, what could not be read would be lost.
    let over = Command::SaveCapture {
        path: path("cut.pcapng"),
    };
    let refused = engine.handle(over).remove(0);
    let code = match refused {
        Event::Error { code, .. } => code,
        other => panic!("{other:?}"),
    };
    assert_eq!(code, ErrorCode::Refused);
    let left = std::fs::read(path("cut.pcapng")).unwrap();
    assert_eq!(left.len(), bytes.len() - 10);

    // What is captured now does not mix with it.
    capture(&mut engine, start);
    wait_for(&mut engine, &Command::CaptureStatus, some);
    let status = stop(&mut engine);
    assert!(status.unsaved && status.file.is_none());
    let packets = Command::Query(query(View::Packets));
    let Event::PacketRows { rows, .. } = engine.handle(packets).remove(0) else {
        panic!()
    };
    assert_eq!(rows[0].at_us, 0);
}

const HOUR: u64 = 3_600_000;
/// Once the first day, when it only learns, is over.
const LATER: u64 = 2_000 + 24 * HOUR;

/// It has watched for a day.
fn watching() -> Monitor {
    let mut monitor = monitor_with(FULL);
    monitor.start_alerts(Alerts::default(), 2_000);
    monitor
}

fn alerts(monitor: &Monitor) -> Vec<Alert> {
    match monitor.query(&sorted(View::Alerts, Column::LastSeen, false), LATER) {
        Event::AlertRows { rows, .. } => rows,
        event => panic!("{event:?}"),
    }
}

fn listener(pid: u32, local: &str, proto: Proto) -> Socket {
    Socket {
        proto,
        local: addr(local),
        remote: None,
        pid: Some(pid),
        state: None,
        opened_ms: None,
    }
}

#[test]
fn the_first_time_a_program_connects_is_told_once() {
    let mut monitor = watching();
    let connect = |monitor: &mut Monitor, pid, local: &str, remote: &str, now| {
        monitor.apply(traffic(pid, local, remote, 100), now);
        monitor.note_history(15, now, true);
        alerts(monitor).len()
    };
    // The first day it only learns.
    assert_eq!(connect(&mut monitor, 10, WIFI, WEB, 3_000), 0);
    // The same one again, the machine itself and the local network are nothing new.
    let other = "192.168.1.10:50001";
    assert_eq!(connect(&mut monitor, 10, other, WEB, LATER), 0);
    assert_eq!(
        connect(&mut monitor, 1, "127.0.0.1:50002", "127.0.0.1:80", LATER),
        0
    );
    let near = "192.168.1.77:80";
    assert_eq!(
        connect(&mut monitor, 1, "192.168.1.10:50003", near, LATER),
        0
    );
    let new = "192.168.1.10:50004";
    assert_eq!(connect(&mut monitor, 1, new, WEB, LATER), 1);
    assert_eq!(connect(&mut monitor, 1, other, WEB, LATER), 1);
    let alert = alerts(&monitor).remove(0);
    assert_eq!(alert.name.as_deref(), Some("explorer.exe"));
    let What::Connected { remote, host, .. } = alert.what else {
        panic!("{alert:?}")
    };
    assert_eq!(remote.unwrap().port, addr(WEB).port());
    assert_eq!(host, None);
}

/// Of a program: it is only told how much it matters once it is known who signs it.
#[test]
fn how_much_an_alert_matters() {
    use SignatureStatus::{Invalid, Pending, Unknown, Unsigned, Valid};
    let connected = |moved| What::Connected {
        remote: None,
        host: None,
        place: None,
        moved,
    };
    let listed = What::Listed {
        remote: None,
        host: None,
        place: None,
    };
    let port = |port| What::Listening { port, more: vec![] };
    let spike = What::Spike { used: 2, usual: 1 };
    let proxy = |set: bool| What::Proxy {
        now: Vec::from_iter(set.then(|| ProxySetting {
            origin: ProxyOrigin::User,
            kind: ProxyKind::Server,
            value: "127.0.0.1:8080".into(),
        })),
    };
    let dns = |servers: &[&str]| What::Dns {
        adapter: "Wi-Fi".into(),
        now: servers.iter().map(|ip| ip.to_string()).collect(),
    };
    let hosts = |address: &str| What::Hosts {
        names: vec![Pointed {
            name: "bank.example".into(),
            address: address.into(),
        }],
        total: 1,
    };
    let (critical, review, usual) = (Severity::Critical, Severity::Review, Severity::Usual);
    for (what, signed, expected) in [
        (connected(false), Some(Valid), usual),
        (connected(false), Some(Pending), usual),
        (connected(false), Some(Unsigned), review),
        (connected(false), Some(Unknown), review),
        (connected(false), None, review),
        (connected(false), Some(Invalid), critical),
        (connected(true), Some(Valid), usual),
        (connected(true), Some(Pending), usual),
        (connected(true), Some(Unsigned), critical),
        (listed, Some(Valid), critical),
        (port(3_000), Some(Valid), usual),
        (port(3_000), Some(Pending), usual),
        (port(3_000), Some(Unsigned), review),
        (port(3_000), None, review),
        (port(3_389), Some(Valid), critical),
        (spike, Some(Valid), review),
        (proxy(true), None, critical),
        (proxy(false), None, usual),
        (dns(&["192.168.1.2", "9.9.9.9"]), None, critical),
        (dns(&["192.168.1.2"]), None, review),
        (hosts("93.184.216.34"), None, critical),
        (hosts("192.168.1.5"), None, review),
        (hosts("0.0.0.0"), None, usual),
        (hosts("::1"), None, usual),
    ] {
        let alert = Alert {
            id: 1,
            at_ms: LATER,
            seen: false,
            name: None,
            path: None,
            signature: signed.map(|status| Signature {
                status,
                signer: None,
            }),
            what,
        };
        assert_eq!(severity(&alert), expected, "{alert:?}");
    }
}

/// Whoever wants to go unnoticed takes the name of another.
#[test]
fn a_known_name_in_another_folder_is_told() {
    let mut monitor = monitor_with(FULL);
    // From when only the names were kept.
    let saved = serde_json::json!({ "learning_until_ms": 1, "programs": ["chrome.exe"] });
    monitor.start_alerts(serde_json::from_value(saved).unwrap(), 2_000);
    let mut connect = |pid: u32, path: &str| {
        let program = ProcessInfo {
            path: Some(path.into()),
            ..info(pid, "chrome.exe", 1)
        };
        monitor.apply(SourceEvent::ProcessStarted(program), LATER);
        let local = format!("192.168.1.10:{}", 50_000 + pid);
        monitor.apply(traffic(pid, &local, WEB, 100), LATER);
        monitor.note_history(15, LATER, true);
        alerts(&monitor).len()
    };
    assert_eq!(connect(101, r"C:\Chrome\131.0\chrome.exe"), 0);
    assert_eq!(connect(102, r"C:\Chrome\132.0\chrome.exe"), 0, "an update");
    assert_eq!(connect(103, r"C:\Temp\chrome.exe"), 1);
    assert_eq!(connect(104, r"C:\temp\Chrome.exe"), 1);
    // Its card waits until it is known that nobody signs it.
    let status = monitor.alert_status(LATER);
    assert_eq!((status.unseen, status.notice), (0, None));
    let unsigned = Signature {
        status: SignatureStatus::Unsigned,
        signer: None,
    };
    monitor.set_signature(r"C:\Temp\chrome.exe", unsigned);
    let status = monitor.alert_status(LATER);
    assert_eq!((status.unseen, status.critical), (1, 1));
    assert!(status.notice.is_some());
    let only = |severity| {
        let query = Query {
            severity: Some(severity),
            ..query(View::Alerts)
        };
        match monitor.query(&query, LATER) {
            Event::AlertRows { total, .. } => total,
            event => panic!("{event:?}"),
        }
    };
    assert_eq!((only(Severity::Critical), only(Severity::Review)), (1, 0));
}

/// The card of the firewall says it too, before letting it through.
#[test]
fn a_disguise_is_not_hidden_by_its_capitals() {
    let mut alerts = Alerts::default();
    let good = r"C:\Chrome\131.0\chrome.exe";
    assert!(!alerts.moved("chrome.exe", good), "nobody was known");
    assert_eq!(alerts.connects("chrome.exe", Some(good)), Some(false));
    assert_eq!(alerts.connects("chrome.exe", Some(good)), None);
    assert!(!alerts.moved("Chrome.exe", r"C:\Chrome\132.0\Chrome.exe"));
    let bad = r"C:\Temp\Chrome.exe";
    assert!(alerts.moved("Chrome.exe", bad));
    assert_eq!(alerts.connects("Chrome.exe", Some(bad)), Some(true));
    assert!(!alerts.moved("Chrome.exe", bad), "it was already told");
}

#[test]
fn without_history_an_alert_does_not_say_where() {
    let places = |monitor: &Monitor| {
        let rows = alerts(monitor).into_iter();
        let known = rows.filter(
            |alert| matches!(&alert.what, What::Connected { remote, .. } if remote.is_some()),
        );
        known.count()
    };
    let mut monitor = watching();
    monitor.apply(traffic(10, WIFI, WEB, 100), LATER);
    monitor.note_history(15, LATER, true);
    assert_eq!(places(&monitor), 1);
    monitor.forget_places();
    assert_eq!(places(&monitor), 0);
    monitor.keep_history(false).unwrap();
    monitor.apply(traffic(1, "192.168.1.10:50001", WEB, 100), LATER);
    monitor.note_history(15, LATER, true);
    assert_eq!((places(&monitor), alerts(&monitor).len()), (0, 2));
}

#[test]
fn a_new_port_is_told_if_the_network_reaches_it() {
    let mut monitor = watching();
    let mut open = |sockets: &[Socket], now| {
        monitor.set_sockets(sockets, now);
        alerts(&monitor).len()
    };
    let tcp = |pid, local| listener(pid, local, Proto::Tcp);
    assert_eq!(open(&[tcp(10, "0.0.0.0:8080")], 3_000), 0);
    assert_eq!(open(&[tcp(10, "0.0.0.0:8080")], LATER), 0);
    assert_eq!(open(&[tcp(10, "127.0.0.1:9000")], LATER), 0);
    let udp = listener(10, "0.0.0.0:9000", Proto::Udp);
    assert_eq!(open(&[udp], LATER), 0);
    // Of another program, and on another port.
    assert_eq!(open(&[tcp(1, "0.0.0.0:8080")], LATER), 1);
    assert_eq!(open(&[tcp(10, "0.0.0.0:9000")], LATER), 2);
    // From then on they go to the row of their program, and those that Windows hands out are one.
    for local in [
        "0.0.0.0:1030",
        "0.0.0.0:49700",
        "0.0.0.0:51234",
        "0.0.0.0:1030",
    ] {
        assert_eq!(open(&[tcp(10, local)], LATER), 2);
    }
    let what = What::Listening {
        port: 49_700,
        more: vec![1_030, 9_000],
    };
    assert_eq!(alerts(&monitor)[1].what, what);
    // Those of remote control are always told.
    let remote = [tcp(10, "0.0.0.0:3389"), tcp(10, "0.0.0.0:5900")];
    monitor.set_sockets(&remote, LATER);
    assert_eq!(alerts(&monitor).len(), 4);
}

/// Up to 0.4.10 there was an alert for each port.
#[test]
fn the_alerts_of_each_port_become_one_for_each_program() {
    let opened = |id: u64, name: &str, port: u16, seen: bool| {
        serde_json::json!({
            "id": id, "at_ms": LATER, "seen": seen, "name": name, "path": format!(r"C:\{name}"),
            "signature": { "status": "unsigned", "signer": null },
            "what": { "kind": "listening", "port": port },
        })
    };
    let list = [
        opened(1, "chrome.exe", 1_030, true),
        opened(2, "other.exe", 1_031, true),
        opened(3, "chrome.exe", 1_032, false),
        opened(4, "chrome.exe", 3_389, true),
        opened(5, "chrome.exe", 1_033, true),
    ];
    let saved = serde_json::json!({ "learning_until_ms": 1, "last_id": 5, "list": list });
    let mut monitor = monitor_with(FULL);
    monitor.start_alerts(serde_json::from_value(saved).unwrap(), 2_000);
    let rows = |monitor: &Monitor| {
        let rows = alerts(monitor).into_iter().map(|alert| match alert.what {
            What::Listening { port, more } => (alert.id, alert.seen, port, more),
            what => panic!("{what:?}"),
        });
        rows.collect::<Vec<_>>()
    };
    let expected = [
        (1, false, 1_033, vec![1_032, 1_030]),
        (2, true, 1_031, vec![]),
        (4, true, 3_389, vec![]),
    ];
    assert_eq!(rows(&monitor), expected);
    // It has already been told, also once it is removed.
    let remove = AlertCommand::Remove { ids: vec![1] };
    monitor.alert(remove).unwrap();
    monitor.set_sockets(&[listener(10, "0.0.0.0:7000", Proto::Tcp)], LATER);
    assert_eq!(rows(&monitor), expected[1..]);
}

#[test]
fn what_is_removed_comes_back_until_the_list_is_left() {
    let mut monitor = watching();
    let unsigned = Signature {
        status: SignatureStatus::Unsigned,
        signer: None,
    };
    monitor.set_signature(r"C:\chrome.exe", unsigned);
    for (pid, port) in [(10, 1_000), (10, 3_389), (1, 1_001), (1, 5_900)] {
        let socket = listener(pid, &format!("0.0.0.0:{port}"), Proto::Tcp);
        monitor.set_sockets(&[socket], LATER);
    }
    let ids = |monitor: &Monitor| {
        let ids = alerts(monitor).into_iter().map(|alert| alert.id);
        let mut ids: Vec<_> = ids.collect();
        ids.sort();
        (ids, monitor.alert_status(LATER).removed)
    };
    let remove = |id| AlertCommand::Remove { ids: vec![id] };
    let clear = |filter: &str, severity| AlertCommand::Clear {
        query: Box::new(Query {
            filter: filter.into(),
            severity,
            ..query(View::Alerts)
        }),
    };
    assert_eq!(ids(&monitor), (vec![1, 2, 3, 4], 0));
    // The critical ones stay, unless they are what is being looked at.
    monitor.alert(clear("", None)).unwrap();
    assert_eq!(ids(&monitor), (vec![2, 4], 2));
    let only = clear("chrome", Some(Severity::Critical));
    monitor.alert(only).unwrap();
    assert_eq!(ids(&monitor), (vec![4], 1));
    // One step at a time.
    monitor.alert(AlertCommand::Undo).unwrap();
    assert_eq!(ids(&monitor), (vec![2, 4], 2));
    monitor.alert(AlertCommand::Undo).unwrap();
    assert_eq!(ids(&monitor), (vec![1, 2, 3, 4], 0));
    monitor.alert(AlertCommand::Undo).unwrap();
    // What is not there leaves nothing to bring back.
    monitor.alert(remove(9)).unwrap();
    monitor.alert(clear("nobody", None)).unwrap();
    assert_eq!(ids(&monitor), (vec![1, 2, 3, 4], 0));

    // Not telling about a program takes its alerts with it, and both come back.
    let names = vec!["chrome.exe".to_string()];
    let mute = AlertCommand::Mute {
        names: names.clone(),
        on: true,
    };
    monitor.alert(mute).unwrap();
    assert_eq!(ids(&monitor), (vec![3, 4], 2));
    assert_eq!(monitor.alert_status(LATER).muted, names);
    monitor.alert(AlertCommand::Undo).unwrap();
    assert_eq!(ids(&monitor), (vec![1, 2, 3, 4], 0));
    assert!(monitor.alert_status(LATER).muted.is_empty());

    // Once the list is left, only the critical ones are still to be seen.
    monitor.alert(remove(1)).unwrap();
    monitor.alert(AlertCommand::Left).unwrap();
    monitor.alert(AlertCommand::Undo).unwrap();
    assert_eq!(ids(&monitor), (vec![2, 3, 4], 0));
    let status = monitor.alert_status(LATER);
    assert_eq!((status.unseen, status.critical), (2, 2));
}

#[test]
fn what_ackwatch_itself_does_is_not_told() {
    let here = std::env::current_exe().unwrap();
    let mut alerts = Alerts::default();
    alerts.start(std::iter::empty(), 0);
    let mut raise = |path: String| {
        let who = Who {
            name: "ackwatch.exe".into(),
            path: Some(path),
            signature: Signature {
                status: SignatureStatus::Unsigned,
                signer: None,
            },
        };
        let what = What::Listening {
            port: 1_000,
            more: vec![],
        };
        alerts.raise(Some(who), what, LATER);
        alerts.rows().len()
    };
    assert_eq!(raise(here.to_str().unwrap().to_uppercase()), 0);
    assert_eq!(raise(r"C:\Temp\ackwatch.exe".into()), 1);
}

#[test]
fn a_port_the_firewall_blocks_is_told_when_it_opens() {
    let mut monitor = watching();
    let socket = [listener(10, "0.0.0.0:9000", Proto::Tcp)];
    let seen = |monitor: &Monitor| {
        let rows = ports(monitor, &sorted(View::Ports, Column::Port, false), LATER);
        (rows[0].exposure, alerts(monitor).len())
    };
    let mut inbound = Inbound {
        profiles: vec![Profile {
            on: true,
            ..Profile::default()
        }],
        ..Inbound::default()
    };
    monitor.set_inbound(inbound.clone());
    monitor.set_sockets(&socket, LATER);
    assert_eq!(seen(&monitor), (Exposure::Filtered, 0));
    inbound.profiles[0].allows = true;
    monitor.set_inbound(inbound);
    monitor.set_sockets(&socket, LATER);
    assert_eq!(seen(&monitor), (Exposure::Exposed, 1));
}

#[test]
fn dns_servers_set_by_hand_are_told_once_per_adapter() {
    let card = |id: &str, own: &[&str]| Adapter {
        id: id.into(),
        name: format!("Card {id}"),
        own_dns: own.iter().map(|ip| ip.parse().unwrap()).collect(),
        physical: true,
        ..Adapter::default()
    };
    let mut monitor = watching();
    // What there is at first is usual.
    monitor.set_adapters(&[card("a", &["9.9.9.9"])], LATER);
    let mut change = |adapters: &[Adapter]| {
        monitor.set_adapters(adapters, LATER);
        alerts(&monitor)
    };
    assert_eq!(change(&[card("a", &["9.9.9.9"])]), []);
    assert_eq!(change(&[card("a", &[])]), [], "those of the network again");
    let told = change(&[card("a", &["9.9.9.9", "203.0.113.5"])]);
    let what = What::Dns {
        adapter: "Card a".into(),
        now: vec!["9.9.9.9".into(), "203.0.113.5".into()],
    };
    assert_eq!((told.len(), &told[0].what), (1, &what));
    assert_eq!(change(&[card("a", &["203.0.113.5"])]).len(), 1);
    // The network's are not told, nor those of a VPN, which sets them each time.
    let given = Adapter {
        dns: vec!["203.0.113.7".parse().unwrap()],
        ..card("a", &[])
    };
    let vpn = |physical, tunnel| Adapter {
        physical,
        tunnel,
        ..card("b", &["10.8.0.1"])
    };
    assert_eq!(
        change(&[given, vpn(false, false), vpn(true, true)]).len(),
        1
    );
    // One that was unplugged on the first day.
    assert_eq!(change(&[card("c", &["203.0.113.5"])]).len(), 2);
}

#[test]
fn a_name_in_the_hosts_file_is_told_when_it_is_new_or_goes_to_the_internet() {
    let mut monitor = watching();
    monitor.set_hosts(
        "127.0.0.1 localhost # mine\n192.168.1.5 nas Docker.internal",
        LATER,
    );
    let mut change = |text: &str| {
        let before = alerts(&monitor).len();
        monitor.set_hosts(text, LATER);
        let mut all = alerts(&monitor);
        let told = all.len() - before;
        assert!(told < 2);
        (told == 1).then(|| match all.pop().unwrap().what {
            What::Hosts { names, total } => {
                let names = names
                    .iter()
                    .map(|one| format!("{} {}", one.name, one.address));
                (names.collect::<Vec<_>>().join(", "), total)
            }
            what => panic!("{what:?}"),
        })
    };
    let one = |text: &str| Some((text.to_string(), 1));
    assert_eq!(
        change("#1.2.3.4 bank.example\n192.168.1.9 docker.internal NAS\nnonsense"),
        None
    );
    let bank = "93.184.216.34\tBank.Example\r\n";
    assert_eq!(change(bank), one("bank.example 93.184.216.34"));
    assert_eq!(change(bank), None);
    assert_eq!(change(""), None);
    assert_eq!(change(bank), None, "it was already told");
    assert_eq!(change("8.8.8.8 bank.example"), one("bank.example 8.8.8.8"));
    assert_eq!(change("0.0.0.0 bank.example"), None);
    assert_eq!(
        change("0.0.0.0 update.example"),
        one("update.example 0.0.0.0")
    );
    assert_eq!(change("2606:4700::1 nas"), one("nas 2606:4700::1"));

    assert_eq!(change(&format!("8.8.8.8 {}", "a".repeat(300))), None);

    let many: String = (0..50)
        .map(|n| format!("0.0.0.0 ads{n:02}.example\n"))
        .collect();
    let (names, total) = change(&many).unwrap();
    assert!(names.starts_with("ads00.example 0.0.0.0, ads01.example"));
    assert_eq!((names.split(", ").count(), total), (3, 50));

    // Of a list of what is not to be seen, only what leads somewhere matters.
    let list: String = (0..6_000)
        .map(|n| format!("0.0.0.0 bad{n}.example\n"))
        .collect();
    assert_eq!(change(&list), None);
    let both = list + "8.8.4.4 shop.example";
    assert_eq!(change(&both), one("shop.example 8.8.4.4"));

    // The three that are told are those that matter most, wherever they are.
    let last = "0.0.0.0 a.example\n0.0.0.0 b.example\n0.0.0.0 c.example\n192.168.1.5 d.example\n8.8.8.8 e.example";
    let told = "e.example 8.8.8.8, d.example 192.168.1.5, a.example 0.0.0.0";
    assert_eq!(change(last), Some((told.into(), 5)));
}

#[test]
fn using_much_more_than_usual_is_told_once_a_day() {
    const MB: u64 = 1 << 20;
    let told = |before: &[u64], today: u64| {
        let mut usage = Usage::default();
        for (day, used) in before.iter().enumerate() {
            usage.add(90 + day as u32, "chrome.exe", None, (used * MB, 0));
        }
        usage.add(100, "chrome.exe", None, (0, today * MB));
        let mut monitor = watching();
        monitor.merge_usage(usage);
        monitor.count_usage(100);
        monitor.tick(LATER);
        monitor.tick(LATER);
        alerts(&monitor)
    };
    assert_eq!(told(&[100, 200, 300], 599), []);
    assert_eq!(told(&[1, 1, 1], 499), []);
    // Without other days there is nothing usual.
    assert_eq!(told(&[100, 200], 5_000), []);
    let alerts = told(&[100, 200, 300], 600);
    let (used, usual) = (600 * MB, 200 * MB);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].what, What::Spike { used, usual });
}

#[test]
fn a_change_of_proxy_is_told_and_the_environment_is_not_windows() {
    let proxy = |origin, kind, value: &str| ProxySetting {
        origin,
        kind,
        value: value.into(),
    };
    let (user, server) = (ProxyOrigin::User, ProxyKind::Server);
    let one = proxy(user, server, "127.0.0.1:8080");
    let mut monitor = watching();
    monitor.set_proxies(vec![], 3_000);
    let mut change = |proxies: &[ProxySetting]| {
        monitor.set_proxies(proxies.to_vec(), LATER);
        alerts(&monitor)
    };
    assert_eq!(
        change(&[proxy(ProxyOrigin::Environment, server, "HTTP_PROXY=a")]),
        []
    );
    assert_eq!(change(&[proxy(user, ProxyKind::Detect, "WPAD")]), []);
    let now = |proxies: Vec<_>| What::Proxy { now: proxies };
    let all = [one.clone(), proxy(user, ProxyKind::Exceptions, "<local>")];
    assert_eq!(change(&all)[0].what, now(vec![one.clone()]));
    assert_eq!(change(&[one]).len(), 1);
    assert_eq!(change(&[])[1].what, now(vec![]));
}

#[test]
fn alerts_are_marked_and_can_be_turned_off() {
    let mut monitor = watching();
    let port = |monitor: &mut Monitor, pid, port: u16| {
        let socket = listener(pid, &format!("0.0.0.0:{port}"), Proto::Tcp);
        monitor.set_sockets(&[socket], LATER);
    };
    let card = |monitor: &Monitor, now| monitor.alert_status(now).notice.map(|alert| alert.id);
    let unsigned = Signature {
        status: SignatureStatus::Unsigned,
        signer: None,
    };
    monitor.set_signature(r"C:\chrome.exe", unsigned);
    // Only those of Remote Desktop and VNC have a card.
    for number in [1_000, 3_389, 5_900] {
        port(&mut monitor, 10, number);
    }
    let status = monitor.alert_status(LATER);
    assert_eq!(
        (status.watching, status.unseen, status.critical),
        (true, 3, 2)
    );
    assert_eq!(card(&monitor, LATER), Some(2));
    // The card goes away and it is still unseen; seen, both.
    monitor.alert(AlertCommand::Told { id: 2 }).unwrap();
    assert_eq!(monitor.alert_status(LATER).unseen, 3);
    assert_eq!(card(&monitor, LATER), Some(3));
    monitor.alert(AlertCommand::Seen { id: 2 }).unwrap();
    assert_eq!(monitor.alert_status(LATER).unseen, 2);
    assert_eq!(card(&monitor, LATER), Some(3));
    // It is about what has just happened.
    assert_eq!(card(&monitor, LATER + HOUR), None);
    monitor.alert(AlertCommand::Left).unwrap();
    assert_eq!(monitor.alert_status(LATER).unseen, 1);

    let mute = |on| AlertCommand::Mute {
        names: vec!["chrome.exe".into()],
        on,
    };
    monitor.alert(mute(true)).unwrap();
    assert_eq!(monitor.alert_status(LATER).muted, ["chrome.exe"]);
    port(&mut monitor, 10, 22);
    assert_eq!(alerts(&monitor).len(), 0);
    monitor.alert(mute(false)).unwrap();
    let kind = |on| AlertCommand::Kind {
        kind: AlertKind::Listening,
        on,
    };
    monitor.alert(kind(false)).unwrap();
    port(&mut monitor, 10, 23);
    assert_eq!(alerts(&monitor).len(), 0);
    // What happened meanwhile does not come back.
    monitor.alert(kind(true)).unwrap();
    port(&mut monitor, 10, 23);
    assert_eq!(alerts(&monitor).len(), 0);
    port(&mut monitor, 10, 5_985);
    assert_eq!(alerts(&monitor).len(), 1);
    // A month later they go, but not because of a clock that is wrong for a while.
    let month = LATER + 31 * 24 * HOUR;
    monitor.tick(month);
    assert_eq!(alerts(&monitor).len(), 1);
    for day in 31..38 {
        monitor.count_usage(day);
    }
    monitor.tick(month);
    assert_eq!(alerts(&monitor), []);
}

/// It began with the clock a year ahead, and then Windows set it right.
#[test]
fn a_clock_that_was_wrong_does_not_leave_it_learning() {
    let mut monitor = monitor_with(FULL);
    monitor.start_alerts(Alerts::default(), 365 * 24 * HOUR);
    monitor.tick(2_000);
    let learning = |now| monitor.alert_status(now).learning_until_ms;
    assert_eq!((learning(2_000), learning(LATER)), (Some(LATER), None));
}

#[test]
fn an_alert_says_who_signs_it_once_it_is_known() {
    let mut monitor = watching();
    monitor.set_sockets(&[listener(10, "0.0.0.0:1000", Proto::Tcp)], LATER);
    let signed = |monitor: &Monitor| alerts(monitor)[0].signature.clone().unwrap().status;
    assert_eq!(signed(&monitor), SignatureStatus::Pending);
    let unsigned = Signature {
        status: SignatureStatus::Unsigned,
        signer: None,
    };
    monitor.set_signature(r"C:\chrome.exe", unsigned);
    assert_eq!(signed(&monitor), SignatureStatus::Unsigned);
}

#[test]
fn what_has_already_been_used_is_not_new() {
    let mut usage = Usage::default();
    usage.add(100, "chrome.exe", None, (1, 0));
    let mut monitor = monitor_with(FULL);
    monitor.merge_usage(usage);
    monitor.start_alerts(Alerts::default(), 2_000);
    monitor.apply(traffic(10, WIFI, WEB, 100), LATER);
    monitor.note_history(15, LATER, true);
    assert_eq!(alerts(&monitor), []);
}

#[test]
fn alerts_survive_closing_and_a_damaged_file_starts_again() {
    let run = |disk: &Disk| {
        let system = FakeSystem(mpsc::channel().0, Session::Fine);
        let mut engine = Engine::with_monitor(Box::new(Counting(system, disk.clone())));
        wait_for(
            &mut engine,
            &Command::AlertStatus,
            |event| matches!(event, Event::Alerts(status) if status.watching == (disk.broken != Some(io::ErrorKind::ResourceBusy))),
        );
        drop(engine);
        disk.alerts.lock().unwrap().clone()
    };
    let mut disk = Disk::default();
    let first = run(&disk);
    assert_ne!(first, Alerts::default());
    assert_eq!(run(&disk), first);
    // What cannot be read is not overwritten.
    disk.broken = Some(io::ErrorKind::ResourceBusy);
    assert_eq!(run(&disk), first);
    disk.broken = Some(io::ErrorKind::InvalidData);
    let again = run(&disk);
    assert!(again != first && again != Alerts::default());
}

/// Of a program, a second ago.
fn connected(id: u64, name: &str) -> serde_json::Value {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    serde_json::json!({
        "id": id, "at_ms": now.unwrap().as_millis() as u64 - 1_000, "seen": false,
        "name": name, "path": format!(r"C:\{name}"),
        "signature": { "status": "invalid", "signer": null },
        "what": {
            "kind": "connected", "host": "example.com", "place": null,
            "remote": { "ip": "93.184.216.34", "port": 443 },
        },
    })
}

fn with_alerts(list: &[serde_json::Value]) -> Disk {
    let saved = serde_json::json!({
        "learning_until_ms": 1, "programs": ["chrome.exe"], "last_id": list.len(), "list": list,
    });
    let disk = Disk::default();
    *disk.alerts.lock().unwrap() = serde_json::from_value(saved).unwrap();
    disk
}

/// A firewall that is on and has decided about Chrome.
struct Decided;

impl Wall for Decided {
    fn available(&self) -> bool {
        true
    }
    fn windows_rules(&self) -> &'static [(&'static str, bool)] {
        &[]
    }
    fn apply(&mut self, _: &Rules) -> io::Result<()> {
        Ok(())
    }
    fn remove(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn watch(&mut self, _: AttemptSink) -> io::Result<()> {
        Ok(())
    }
    fn load(&self) -> io::Result<Rules> {
        let mut rules = Rules {
            on: true,
            ..Rules::default()
        };
        rules.decide(r"C:\Chrome.exe", Decision::Allow, None);
        Ok(rules)
    }
    fn save(&self, _: &Rules) -> io::Result<()> {
        Ok(())
    }
    fn moment(&self) -> (usize, u16) {
        (0, 0)
    }
    fn account(&self, _: &str) -> bool {
        false
    }
    fn tools(&self) -> WallTools {
        WallTools {
            verifier: Arc::new(|_| unreachable!()),
            presence: Box::new(|_| Presence::Exists),
            autostart: Box::new(|_| Ok(())),
            simplewall: Box::new(|| false),
        }
    }
}

#[test]
fn what_the_firewall_asks_has_no_second_card() {
    let start = || {
        let disk = with_alerts(&[connected(1, "chrome.exe"), connected(2, "curl.exe")]);
        let system = FakeSystem(mpsc::channel().0, Session::Fine);
        Engine::with_monitor(Box::new(Counting(system, disk)))
    };
    let card = |engine: &mut Engine, id| {
        wait_for(engine, &Command::AlertStatus, |event| {
            matches!(event, Event::Alerts(status) if status.unseen == 2
                && status.notice.as_ref().map(|alert| alert.id) == Some(id))
        });
    };
    card(&mut start(), 1);
    card(&mut start().with_firewall(Box::new(Decided)), 2);
}

#[test]
fn deleting_the_history_deletes_where_the_alerts_say_they_went() {
    let disk = with_alerts(&[connected(1, "curl.exe")]);
    let said = || {
        let alerts = serde_json::to_string(&*disk.alerts.lock().unwrap()).unwrap();
        alerts.contains("example.com")
    };
    assert!(said());
    let system = FakeSystem(mpsc::channel().0, Session::Fine);
    let mut engine = Engine::with_monitor(Box::new(Counting(system, disk.clone())));
    wait_for(
        &mut engine,
        &Command::AlertStatus,
        |event| matches!(event, Event::Alerts(status) if status.unseen == 1),
    );
    engine.handle(Command::ClearHistory);
    // At once, without waiting for the next time it saves.
    assert!(!said());
}

#[test]
fn absurd_amounts_in_a_damaged_history_stay_at_the_most() {
    let most = u64::MAX;
    let row = format!(r#"[1,"a.exe","site.test",443,false,"tcp",{most},{most},1]"#);
    let damaged: Day = serde_json::from_str(&format!("[{row},{row}]")).unwrap();
    let disk = Disk::default();
    for day in TODAY - 2..=TODAY {
        disk.save(day, &damaged).unwrap();
    }
    let asked = Past {
        days: 364, // several days in the same bar
        back: 0,
        by: By::Application,
    };
    let mut journal = Journal::default();
    journal.merge(TODAY, damaged.clone());
    let want = journal.want(asked, TODAY);
    let shelf = Shelf::read(&disk, &want);
    let query = Query {
        sort: Some(Sort {
            column: Column::Total,
            desc: true,
        }),
        ..past(364, 0, By::Application)
    };
    let found = journal.find(&shelf, &want, By::Application, &query, |_| None, &[]);
    let Ok(found) = found else {
        panic!("it was not answered");
    };
    assert_eq!(
        (found.rows[0].down_bytes, found.rows[0].up_bytes),
        (most, most)
    );
    assert_eq!(found.bars.last(), Some(&(most, most)));
}
