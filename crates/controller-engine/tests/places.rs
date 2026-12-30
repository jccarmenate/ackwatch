//! The place of each address, where it is seen.

use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    thread,
    time::{Duration, Instant, SystemTime},
};

use controller_engine::{
    alerts::Alerts,
    journal::{Day, Found, Shelf},
    monitor::Monitor,
    places::{Atlas, Listed, Maps, Places},
    system::{Coverage, ProcessInfo, SourceEvent},
};
use controller_protocol::*;

struct Two;

fn atlas() -> Atlas {
    let countries = "1.0.0.0,1.255.255.255,DE\n2.0.0.0,2.255.255.255,NL\n3.0.0.0,3.0.0.255,NO\n";
    let owners = "1.0.0.0,1.255.255.255,1,\"Zeta; S.A.\"\n2.0.0.0,2.0.0.255,2,Alfa\n";
    let country = |code: &str| {
        let (es, en) = match code {
            "DE" => ("Alemania", "Germany"),
            "NL" => ("Países Bajos", "Netherlands"),
            _ => ("Noruega", "Norway"),
        };
        let (code, es, en) = (code.into(), es.into(), en.into());
        Some(Country { code, es, en })
    };
    Atlas::read(countries.as_bytes(), owners.as_bytes(), country).unwrap()
}

impl Maps for Two {
    fn latest(&self) -> Option<Month> {
        Some((2026, 12))
    }
    fn load(&self, _: Month) -> io::Result<Atlas> {
        Ok(atlas())
    }
    fn update(&self, _: Option<Month>) -> io::Result<()> {
        Ok(())
    }
    fn listed(&self) -> Option<SystemTime> {
        Some(SystemTime::now())
    }
    fn load_listed(&self) -> io::Result<Listed> {
        let text = "{\"cidr\":\"9.9.9.0/24\"}\n{\"cidr\":\"2.0.0.0/24\"}\n{\"records\":2}\n";
        Listed::read(text.as_bytes())
    }
    fn update_listed(&self) -> io::Result<()> {
        unreachable!("it has just been brought")
    }
    fn remove_listed(&self) -> io::Result<()> {
        unreachable!()
    }
}

/// With nothing seen yet.
fn placed() -> Monitor {
    let places = Arc::new(Places::new(Some(Arc::new(Two))));
    places.refresh();
    let start = Instant::now();
    while matches!(places.status(), Event::Places { month: None, .. }) {
        assert!(start.elapsed() < Duration::from_secs(10));
        thread::sleep(Duration::from_millis(5));
    }
    let mut monitor = Monitor::new(Coverage {
        level: Level::Full,
        reason: None,
    });
    monitor.set_places(places);
    let process = |pid: u32, name: &str| ProcessInfo {
        pid,
        started_ms: pid.into(),
        parent_pid: 0,
        name: name.into(),
        path: None,
        command_line: None,
        user: None,
    };
    let processes = vec![process(10, "one.exe"), process(11, "two.exe")];
    monitor.set_processes(processes, 500);
    monitor
}

fn moved(pid: u32, proto: Proto, ports: (u16, u16), remote: &str, received: bool) -> SourceEvent {
    SourceEvent::Traffic {
        proto,
        local: SocketAddr::from(([192, 168, 1, 10], ports.0)),
        remote: SocketAddr::new(remote.parse().unwrap(), ports.1),
        pid,
        received,
        bytes: 100,
    }
}

fn monitor() -> Monitor {
    let mut monitor = placed();
    for (n, remote) in ["1.2.3.4", "2.0.0.1", "3.0.0.1", "9.9.9.9", "192.168.1.1"]
        .into_iter()
        .enumerate()
    {
        let event = SourceEvent::Traffic {
            proto: Proto::Tcp,
            local: SocketAddr::from(([192, 168, 1, 10], 50_000 + n as u16)),
            remote: SocketAddr::new(remote.parse().unwrap(), 443),
            pid: 10,
            received: true,
            bytes: 1,
        };
        monitor.apply(event, 1_000);
    }
    monitor
}

fn query(filter: &str, column: Column, spanish: bool) -> Query {
    Query {
        view: View::Connections,
        filter: filter.into(),
        sort: Some(Sort {
            column,
            desc: false,
        }),
        process: None,
        active: false,
        reach: None,
        past: None,
        traffic: None,
        severity: None,
        marks: vec![],
        spanish,
        offset: 0,
        limit: 50,
    }
}

fn found(filter: &str, column: Column, spanish: bool) -> Vec<String> {
    match monitor().query(&query(filter, column, spanish), 2_000) {
        Event::ConnectionRows { rows, .. } => rows.into_iter().map(|row| row.remote.ip).collect(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn connections_are_sorted_and_searched_by_place() {
    let nowhere = ["9.9.9.9", "192.168.1.1"];
    let of = |first: [&'static str; 3]| [&first[..], &nowhere].concat();
    let english = found("", Column::Country, false);
    assert_eq!(english, of(["1.2.3.4", "2.0.0.1", "3.0.0.1"]));
    let spanish = found("", Column::Country, true);
    assert_eq!(spanish, of(["1.2.3.4", "3.0.0.1", "2.0.0.1"]));
    let owners = found("", Column::Owner, false);
    assert_eq!(owners[..2], ["2.0.0.1", "1.2.3.4"]);
    assert_eq!(found("países", Column::Name, true), ["2.0.0.1"]);
    assert_eq!(found("nether", Column::Name, false), ["2.0.0.1"]);
    assert!(found("países", Column::Name, false).is_empty());
    assert_eq!(found("zeta", Column::Name, true), ["1.2.3.4"]);
    assert_eq!(found("país:\"países ba\"", Column::Name, true), ["2.0.0.1"]);
    assert_eq!(found("dueño:zeta", Column::Name, true), ["1.2.3.4"]);
    // Whose place is not known is not in that country either.
    assert_eq!(found("-country:nether", Column::Name, false).len(), 4);

    let query = query("alfa", Column::Name, true);
    let (csv, count) = monitor().csv(&query, ';', 2_000).unwrap();
    assert_eq!(count, 1);
    assert!(
        csv.lines()
            .next()
            .unwrap()
            .contains(";country;owner;listed;"),
        "{csv}"
    );
    assert!(csv.contains(";Países Bajos;Alfa;yes;"), "{csv}");
}

#[test]
fn those_with_a_bad_name_can_be_searched_for() {
    let bad = ["2.0.0.1", "9.9.9.9"];
    for filter in ["lista:sí", "lista:SI", "list:yes", "-list:no", "list:y"] {
        assert_eq!(found(filter, Column::Country, true), bad, "{filter}");
    }
    for filter in ["lista:no", "-lista:sí"] {
        assert_eq!(found(filter, Column::Country, true).len(), 3, "{filter}");
    }
    let refused = monitor().query(&query("lista:quizás", Column::Name, true), 2_000);
    assert!(matches!(
        refused,
        Event::Error {
            code: ErrorCode::BadValue,
            ..
        }
    ));
}

fn told(monitor: &Monitor) -> Vec<(Option<String>, Option<String>)> {
    let all = Query {
        view: View::Alerts,
        ..query("", Column::LastSeen, false)
    };
    let Event::AlertRows { rows, .. } = monitor.query(&all, 3_000) else {
        panic!()
    };
    let bad = rows.into_iter().filter_map(|alert| match alert.what {
        What::Listed { remote, place, .. } => {
            assert_eq!(remote.is_some(), place.is_some());
            Some((alert.name, place.and_then(|place| place.listed)))
        }
        _ => None,
    });
    bad.collect()
}

/// Also the first day: it is not a matter of what is usual.
#[test]
fn connecting_to_a_network_with_a_bad_name_is_told_once_for_each_program() {
    let mut monitor = placed();
    monitor.start_alerts(Alerts::default(), 1_000);
    let go = |monitor: &mut Monitor, event| {
        monitor.apply(event, 2_000);
        monitor.note_history(15, 2_000, true);
        told(monitor).len()
    };
    let tcp = |pid, port, remote| moved(pid, Proto::Tcp, (port, 443), remote, true);
    assert_eq!(go(&mut monitor, tcp(10, 50_000, "1.2.3.4")), 0);
    assert_eq!(go(&mut monitor, tcp(10, 50_001, "2.0.0.1")), 1);
    assert_eq!(
        go(&mut monitor, tcp(10, 50_002, "2.0.0.200")),
        1,
        "the same network"
    );
    assert_eq!(go(&mut monitor, tcp(10, 50_003, "9.9.9.9")), 2);
    assert_eq!(go(&mut monitor, tcp(11, 50_004, "9.9.9.9")), 3);
    let last = told(&monitor).pop().unwrap();
    assert_eq!(last, (Some("two.exe".into()), Some("9.9.9.0/24".into())));

    // Anyone can send a datagram: only answering it counts.
    let udp = |received| moved(11, Proto::Udp, (51_413, 6_881), "2.0.0.9", received);
    assert_eq!(go(&mut monitor, udp(true)), 3);
    assert_eq!(go(&mut monitor, udp(false)), 4);

    // What it knows is kept with it, until the history is deleted.
    let saved = serde_json::to_string(monitor.alerts().unwrap()).unwrap();
    let mut again = placed();
    again.start_alerts(serde_json::from_str(&saved).unwrap(), 2_000);
    assert_eq!(go(&mut again, tcp(10, 50_001, "2.0.0.1")), 4);
    again.forget_places();
    let nowhere = told(&again)
        .into_iter()
        .all(|(_, network)| network.is_none());
    assert!(nowhere);

    // Without a history it is told once for each program, and not where.
    let mut monitor = placed();
    monitor.start_alerts(Alerts::default(), 1_000);
    monitor.keep_history(false).unwrap();
    assert_eq!(go(&mut monitor, tcp(10, 50_001, "2.0.0.1")), 1);
    assert_eq!(go(&mut monitor, tcp(10, 50_003, "9.9.9.9")), 1);
    assert_eq!(told(&monitor), [(Some("one.exe".into()), None)]);
    let saved = serde_json::to_string(monitor.alerts().unwrap()).unwrap();
    assert!(!saved.contains("2.0.0"), "{saved}");

    // It can be turned off like the others.
    let mut monitor = placed();
    monitor.start_alerts(Alerts::default(), 1_000);
    let off = AlertCommand::Kind {
        kind: AlertKind::Listed,
        on: false,
    };
    monitor.alert(off).unwrap();
    assert_eq!(go(&mut monitor, tcp(10, 50_001, "2.0.0.1")), 0);
}

/// Of today, without reading any disk.
fn past(monitor: &Monitor, by: By, filter: &str) -> Found {
    let past = Past {
        days: 1,
        back: 0,
        by,
    };
    let query = Query {
        view: View::History,
        past: Some(past),
        ..query(filter, Column::Total, true)
    };
    let want = monitor.history_wanted(past);
    let found = monitor.find_history(&Shelf::default(), &want, by, &query);
    found.unwrap_or_else(|error| panic!("{error:?}"))
}

#[test]
fn the_history_is_added_up_by_country() {
    let mut monitor = placed();
    monitor.count_usage(100);
    for (n, (pid, remote, times)) in [
        (10, "1.2.3.4", 5),
        (11, "1.2.3.4", 1),
        (10, "3.0.0.1", 4),
        (10, "9.9.9.9", 1),
        (10, "192.168.1.1", 2),
    ]
    .into_iter()
    .enumerate()
    {
        for _ in 0..times {
            let ports = (50_000 + n as u16, 443);
            monitor.apply(moved(pid, Proto::Tcp, ports, remote, true), 1_000);
        }
    }
    monitor.note_history(15, 1_000, true);
    let land = |row: &HistoryRow| match row.land.as_ref().unwrap() {
        Land::Country(country) => country.es.clone(),
        other => format!("{other:?}"),
    };
    let rows = past(&monitor, By::Country, "").rows;
    let rows: Vec<_> = rows.iter().map(|row| (land(row), row.down_bytes)).collect();
    let expected = [
        ("Unknown", 100),
        ("Local", 200),
        ("Noruega", 400),
        ("Alemania", 600),
    ];
    let expected = expected.map(|(name, down)| (name.to_owned(), down));
    assert_eq!(rows, expected);

    // Searching for a country says who and where.
    let names = |by, filter: &str| {
        let rows = past(&monitor, by, filter).rows.into_iter();
        rows.filter_map(|row| row.name.or(row.host))
            .collect::<Vec<_>>()
    };
    let german = names(By::Application, "país:alemania");
    assert_eq!(german, ["two.exe", "one.exe"]);
    assert_eq!(names(By::Destination, "noruega"), ["3.0.0.1"]);
    assert!(names(By::Application, "país:francia").is_empty());
    for local in ["país:local", "país:\"red local\""] {
        assert_eq!(names(By::Destination, local), ["192.168.1.1"], "{local}");
    }
    let plain = past(&monitor, By::Connection, "");
    assert!(plain.rows.iter().all(|row| row.land.is_none()));
    assert_eq!(plain.rows.len(), 5);
}

/// The days saved before 0.2.36 do not have the country, and those without it are saved the same.
#[test]
fn the_days_without_countries_are_as_they_were() {
    let old = r#"[[3,"a.exe","one.com",443,false,"tcp",10,1,2]]"#;
    let day: Day = serde_json::from_str(old).unwrap();
    assert_eq!(serde_json::to_string(&day).unwrap(), old);
    let new = r#"[[3,"a.exe","one.com",443,false,"tcp",10,1,2],[3,"a.exe","one.com",443,false,"tcp",10,1,2,"DE"]]"#;
    let day: Day = serde_json::from_str(new).unwrap();
    assert_eq!(serde_json::to_string(&day).unwrap(), new);
}
