//! The place of each address, where it is seen.

use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use controller_engine::{
    monitor::Monitor,
    places::{Atlas, Maps, Places},
    system::{Coverage, SourceEvent},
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
        let (es, en) = (es.into(), en.into());
        Some(Country { es, en })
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
}

fn monitor() -> Monitor {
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
        csv.lines().next().unwrap().contains(";country;owner;"),
        "{csv}"
    );
    assert!(csv.contains(";Países Bajos;Alfa;"), "{csv}");
}
