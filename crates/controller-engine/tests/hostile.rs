//! What any program of the machine can make the engine take in, without permissions: notices that
//! say anything, and orders with any number or text in them.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
};

use controller_engine::{monitor::Monitor, system::*};
use controller_protocol::*;

/// An easy generator, always the same: what fails can be repeated.
struct Random(u64);

impl Random {
    fn below(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % below as u64) as usize
    }

    fn one<T: Clone>(&mut self, all: &[T]) -> T {
        all[self.below(all.len())].clone()
    }

    fn number(&mut self) -> u64 {
        let any = self.0;
        self.one(&[
            0,
            1,
            2,
            500,
            NOW,
            u32::MAX.into(),
            u64::MAX - 1,
            u64::MAX,
            any,
        ])
    }

    fn address(&mut self) -> SocketAddr {
        let ip: IpAddr = self.one(ADDRESSES).parse().unwrap();
        SocketAddr::new(ip, self.one(&[0, 1, 53, 443, 50_000, u16::MAX]))
    }

    fn text(&mut self) -> String {
        (0..self.below(4)).map(|_| self.one(TEXTS)).collect()
    }

    fn process(&mut self) -> ProcessInfo {
        ProcessInfo {
            pid: self.one(PIDS),
            started_ms: self.number(),
            parent_pid: self.one(PIDS),
            name: self.text(),
            path: self.one(&[None, Some(())]).map(|()| self.text()),
            command_line: None,
            user: self.one(&[None, Some(())]).map(|()| self.text()),
        }
    }

    fn notice(&mut self) -> SourceEvent {
        let (local, remote) = (self.address(), self.address());
        match self.below(8) {
            0 => SourceEvent::ProcessStarted(self.process()),
            1 => SourceEvent::ProcessStopped {
                pid: self.one(PIDS),
                started_ms: self.number(),
            },
            2 => SourceEvent::TcpClosed { local, remote },
            3 => SourceEvent::Resolved {
                pid: self.one(PIDS),
                name: self.text(),
                addresses: vec![local.ip(), remote.ip()],
            },
            _ => SourceEvent::Traffic {
                proto: self.one(&[Proto::Tcp, Proto::Udp]),
                local,
                remote,
                pid: self.one(PIDS),
                received: self.one(&[true, false]),
                bytes: self.number() as u32,
            },
        }
    }

    fn query(&mut self) -> Query {
        let column = self.one(COLUMNS);
        let column = serde_json::from_value(column.into()).unwrap();
        Query {
            view: self.one(&[
                View::Processes,
                View::Connections,
                View::Ports,
                View::Usage,
                View::Alerts,
            ]),
            filter: self.text(),
            sort: self.one(&[None, Some(())]).map(|()| Sort {
                column,
                desc: self.one(&[true, false]),
            }),
            process: self.one(&[None, Some(())]).map(|()| self.key()),
            active: self.one(&[true, false]),
            reach: self.one(&[None, Some(Reach::Internet), Some(Reach::Machine)]),
            past: None,
            traffic: None,
            severity: None,
            marks: vec![self.text()],
            spanish: self.one(&[true, false]),
            offset: self.number() as u32,
            limit: self.number() as u32,
        }
    }

    fn key(&mut self) -> ProcessKey {
        ProcessKey {
            pid: self.one(PIDS),
            started_ms: self.number(),
        }
    }
}

const NOW: u64 = 1_798_000_000_000;
const PIDS: &[u32] = &[0, 1, 4, 10, 20, u32::MAX];
const ADDRESSES: &[&str] = &[
    "0.0.0.0",
    "127.0.0.1",
    "192.168.1.10",
    "93.184.216.34",
    "255.255.255.255",
    "::",
    "::1",
    "::ffff:93.184.216.34",
    "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
];
/// Letters that change size in lowercase, that turn the text around or that mean something.
const TEXTS: &[&str] = &[
    "chrome.exe",
    r"C:\a\",
    "İ",
    "ẞ",
    "\u{202e}",
    "\0",
    "\"",
    "-",
    " ",
    ":",
    ",",
    "=",
    "\r\n",
    "pid:",
    "port:",
    "ip:",
    "país:",
    "lista:",
    "0",
    "18446744073709551615",
    "9-1",
    "::/0",
    "/33",
];
const COLUMNS: &[&str] = &[
    "name",
    "pid",
    "user",
    "signature",
    "down_rate",
    "recent",
    "connections",
    "ports",
    "remote",
    "host",
    "age",
    "rtt",
    "retransmits",
    "port",
    "country",
    "exposure",
    "today",
    "total",
    "quota",
    "alert",
    "hours",
    "info",
];

#[test]
fn whatever_is_told_or_asked_it_goes_on() {
    let mut random = Random(0x2545_f491_4f6c_dd1d);
    // For a long search: `ROUNDS=2000 cargo test --test hostile`.
    let rounds = std::env::var("ROUNDS").map_or(20, |rounds| rounds.parse().unwrap());
    for _ in 0..rounds {
        let mut now = NOW;
        let mut monitor = Monitor::new(Coverage {
            level: Level::Full,
            reason: None,
        });
        monitor.start_alerts(Default::default(), now);
        for _ in 0..300 {
            now += random.below(20_000) as u64;
            match random.below(40) {
                0 => {
                    let all = (0..8).map(|_| random.process()).collect();
                    monitor.set_processes(all, now);
                }
                1 => {
                    let sockets: Vec<_> = (0..8)
                        .map(|_| Socket {
                            proto: random.one(&[Proto::Tcp, Proto::Udp]),
                            local: random.address(),
                            remote: random.one(&[None, Some(())]).map(|()| random.address()),
                            state: None,
                            pid: random.one(&[None, Some(4), Some(10)]),
                            opened_ms: random.one(&[None, Some(())]).map(|()| random.number()),
                        })
                        .collect();
                    monitor.set_sockets(&sockets, now);
                }
                2 => {
                    let names = (0..8).map(|_| (random.address().ip(), random.text()));
                    monitor.set_names(names.collect());
                }
                3 => monitor.set_services(HashMap::from([(4, vec![random.text()])])),
                4 => {
                    monitor.count_usage(20_800);
                    monitor.note_history(random.below(24) as u8, now, true);
                }
                5..15 => monitor.tick(now),
                _ => monitor.apply(random.notice(), now),
            }
            let query = random.query();
            monitor.query(&query, now);
            let _ = monitor.csv(&query, random.one(&[',', ';', '"', '\n', 'İ']), now);
            monitor.detail(random.key(), now);
            monitor.holders(Proto::Tcp, random.number() as u16);
            monitor.alert_status(now);
            monitor.status();
        }
    }
}

#[test]
fn a_huge_search_is_refused() {
    let mut monitor = Monitor::new(Coverage {
        level: Level::Full,
        reason: None,
    });
    for port in 1..1_000 {
        let event = SourceEvent::Traffic {
            proto: Proto::Tcp,
            local: SocketAddr::new([192, 168, 1, 10].into(), port),
            remote: SocketAddr::new([93, 184, 216, 34].into(), 443),
            pid: 10,
            received: true,
            bytes: 1,
        };
        monitor.apply(event, NOW);
    }
    let mut query = Random(1).query();
    (query.view, query.sort, query.process, query.reach) = (View::Connections, None, None, None);
    query.filter = "-a ".repeat(300_000);
    let answer = monitor.query(&query, NOW);
    assert!(matches!(answer, Event::Error { .. }), "{answer:?}");
}
