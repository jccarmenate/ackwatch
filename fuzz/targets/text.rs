//! What comes written: orders to the service, downloaded lists, files that another program or a
//! fault may have changed. The first byte says which.
#![no_main]

use controller_engine::{
    alerts::Alerts,
    firewall::{Firewall, Presence, Rules},
    journal::{Archive, Day, Journal, Shelf},
    monitor::Monitor,
    places::{Atlas, Listed},
    rule, simplewall,
    system::{Coverage, SourceEvent},
    usage::Usage,
};
use controller_protocol::{By, Command, Country, CustomRule, Level, Past, Proto};
use libfuzzer_sys::fuzz_target;

const NOW: u64 = 1_798_000_000_000;
const TODAY: u32 = 20_810;

fuzz_target!(|data: &[u8]| {
    let Some((which, data)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(data);
    match which % 10 {
        0 => order(&text),
        1 => {
            if let Ok(listed) = Listed::read(data) {
                look(&Atlas::default().with(listed));
            }
        }
        2 => {
            let (countries, owners) = text.split_once('|').unwrap_or((&text, &text));
            let named = |code: &str| {
                Some(Country {
                    code: code.into(),
                    es: code.into(),
                    en: code.into(),
                })
            };
            if let Ok(atlas) = Atlas::read(countries.as_bytes(), owners.as_bytes(), named) {
                look(&atlas);
            }
        }
        3 => drop(simplewall::read(&text, |_| Presence::Unknown)),
        4 => {
            let mut monitor = monitor();
            monitor.set_hosts("", NOW);
            monitor.set_hosts(&text, NOW);
            monitor.alert_status(NOW);
        }
        5 => {
            if let Ok(rules) = serde_json::from_str::<Vec<CustomRule>>(&text) {
                rules.iter().for_each(|rule| drop(rule::check(rule)));
                let known = monitor().known(&rules);
                rule::orders(&rules, &known, (6, 1_439));
            }
        }
        6 => {
            if let Ok(rules) = serde_json::from_str::<Rules>(&text) {
                let firewall = Firewall::new(rules);
                firewall.orders();
                firewall.in_force();
                firewall.idle();
                firewall.rules.shut((0, 0));
            }
        }
        7 => {
            if let Ok(usage) = serde_json::from_str::<Usage>(&text) {
                let mut monitor = monitor();
                monitor.count_usage(TODAY);
                monitor.merge_usage(usage);
                monitor.count_usage(TODAY + 1);
                monitor.usage().rows(TODAY);
                monitor.usage().spikes(TODAY);
                monitor.quotas();
            }
        }
        8 => {
            if let Ok(alerts) = serde_json::from_str::<Alerts>(&text) {
                let mut monitor = monitor();
                monitor.start_alerts(alerts, NOW);
                monitor.tick(NOW);
                monitor.alert_status(NOW);
            }
        }
        _ => {
            if let Ok(day) = serde_json::from_str::<Day>(&text) {
                history(day);
            }
        }
    }
});

fn monitor() -> Monitor {
    let mut monitor = Monitor::new(Coverage {
        level: Level::Full,
        reason: None,
    });
    let traffic = SourceEvent::Traffic {
        proto: Proto::Tcp,
        local: ([192, 168, 1, 10], 50_000).into(),
        remote: ([93, 184, 216, 34], 443).into(),
        pid: 10,
        received: true,
        bytes: 100,
    };
    monitor.apply(traffic, NOW);
    monitor
}

/// What anyone may ask the service for.
fn order(text: &str) {
    let monitor = monitor();
    match serde_json::from_str(text) {
        Ok(Command::Query(query)) => drop(monitor.query(&query, NOW)),
        Ok(Command::ExportCsv { query, separator }) => {
            let _ = monitor.csv(&query, separator, NOW);
        }
        Ok(Command::ProcessDetail { process }) => drop(monitor.detail(process, NOW)),
        _ => {}
    }
}

fn look(atlas: &Atlas) {
    for address in [
        "0.0.0.0",
        "93.184.216.34",
        "255.255.255.255",
        "::",
        "2606::1",
    ] {
        atlas.of(address.parse().unwrap());
        atlas.code(address.parse().unwrap());
    }
}

struct One(Day);

impl Archive for One {
    fn days(&self) -> std::io::Result<Vec<u32>> {
        Ok(vec![TODAY - 1])
    }
    fn load(&self, _: u32) -> std::io::Result<Day> {
        Ok(self.0.clone())
    }
    fn save(&self, _: u32, _: &Day) -> std::io::Result<()> {
        Ok(())
    }
    fn remove(&self, _: u32) -> std::io::Result<()> {
        Ok(())
    }
    fn clear(&self) -> std::io::Result<()> {
        Ok(())
    }
    fn load_alerts(&self) -> std::io::Result<Alerts> {
        Ok(Alerts::default())
    }
    fn save_alerts(&self, _: &Alerts) -> std::io::Result<()> {
        Ok(())
    }
}

fn history(day: Day) {
    for days in [1, 2, 364] {
        let past = Past {
            days,
            back: 0,
            by: By::Connection,
        };
        let want = Journal::default().want(past, TODAY);
        Shelf::read(&One(day.clone()), &want);
    }
}
