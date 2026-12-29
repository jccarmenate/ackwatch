//! In the network tab: what each name server answers, and the port and certificate of a machine.
//! The window asks by itself, with the permissions of whoever uses it and without the service.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::mpsc::{Receiver, TryRecvError, channel},
    thread,
    time::Duration,
};

use controller_engine::route::split;
use controller_protocol::{AdapterRow, date};
use controller_win::{
    certificate::{self, Door, Seen, Trust},
    servers::{self, Answer},
};
use eframe::egui::{Grid, Label, RichText, Ui};

use crate::{
    detail::fact,
    format::{UNKNOWN, duration},
    history::day,
    look::{WARNING, palette},
    network::{entry, title},
    texts::{Lang, Texts},
};

const PUBLIC: [(IpAddr, &str); 3] = [
    (IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), "Cloudflare"),
    (IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), "Google"),
    (IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), "Quad9"),
];

type Said = (Answer, Option<Duration>);
type Question = fn(IpAddr, &str) -> Said;
type Look = fn(&str, u16) -> Option<Seen>;

struct Server {
    address: IpAddr,
    /// The adapter that has it, or the company it is from.
    whose: String,
    own: bool,
    said: Option<Said>,
}

struct Visit {
    host: String,
    port: u16,
    /// `None` inside: there is no such name.
    seen: Option<Option<Seen>>,
}

pub struct Probes {
    name: String,
    servers: Vec<Server>,
    asking: Option<Receiver<(usize, Said)>>,
    target: String,
    visit: Option<Visit>,
    looking: Option<Receiver<Option<Seen>>>,
    question: Question,
    look: Look,
}

impl Probes {
    pub fn new() -> Self {
        Self::with(servers::ask, certificate::look)
    }

    pub fn with(question: Question, look: Look) -> Self {
        Self {
            name: "www.example.com".into(),
            servers: Vec::new(),
            asking: None,
            target: "www.example.com:443".into(),
            visit: None,
            looking: None,
            question,
            look,
        }
    }

    pub fn show(&mut self, ui: &mut Ui, adapters: Option<&[AdapterRow]>, lang: Lang) {
        self.receive();
        self.compare(ui, adapters.unwrap_or_default(), lang);
        ui.add_space(24.0);
        self.door(ui, lang);
    }

    fn receive(&mut self) {
        while let Some(asking) = &self.asking {
            match asking.try_recv() {
                Ok((index, said)) => self.servers[index].said = Some(said),
                Err(TryRecvError::Empty) => break,
                // Everybody has finished.
                Err(TryRecvError::Disconnected) => self.asking = None,
            }
        }
        let Some(looking) = &self.looking else { return };
        match looking.try_recv() {
            Ok(seen) => self
                .visit
                .iter_mut()
                .for_each(|visit| visit.seen = Some(seen.clone())),
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => {}
        }
        self.looking = None;
    }

    fn compare(&mut self, ui: &mut Ui, adapters: &[AdapterRow], lang: Lang) {
        let t = lang.t();
        title(ui, t.servers, t.servers_help);
        let able = self.asking.is_none() && !split(&self.name).0.is_empty();
        if entry(ui, &mut self.name, t.servers_name, t.servers_ask, able) {
            self.servers = to_ask(adapters);
            let (tell, answers) = channel();
            for (index, server) in self.servers.iter().enumerate() {
                let (tell, ctx) = (tell.clone(), ui.ctx().clone());
                let (question, address) = (self.question, server.address);
                let name = split(&self.name).0.to_string();
                thread::spawn(move || {
                    let _ = tell.send((index, question(address, &name)));
                    ctx.request_repaint();
                });
            }
            self.asking = Some(answers);
        }
        if self.servers.is_empty() {
            return;
        }
        let quiet = palette(ui).quiet;
        Grid::new("servers")
            .min_col_width(0.0)
            .min_row_height(18.0)
            .spacing([16.0, 4.0])
            .show(ui, |ui| {
                for title in [t.servers_who, "", t.servers_time, t.servers_answer] {
                    ui.colored_label(quiet, title);
                }
                ui.end_row();
                for server in &self.servers {
                    ui.label(server.address.to_string());
                    ui.colored_label(quiet, &server.whose);
                    let time = server.said.as_ref().and_then(|(_, time)| *time);
                    let time = time.map(|time| duration(time.as_micros() as u64, lang));
                    ui.label(time.unwrap_or(UNKNOWN.into()));
                    let text = match &server.said {
                        Some((answer, _)) => told(answer, t),
                        None if self.asking.is_some() => t.checking.into(),
                        None => UNKNOWN.into(),
                    };
                    ui.label(text);
                    ui.end_row();
                }
            });
        if let Some(server) = hiding(&self.servers) {
            let text = t.servers_hidden.replace("{server}", &server.to_string());
            warn(ui, &text);
        }
        let said = |wanted: Answer| {
            let mut answers = self
                .servers
                .iter()
                .filter_map(|server| server.said.as_ref());
            answers.any(|(answer, _)| *answer == wanted)
        };
        if said(Answer::Blocked) {
            warn(ui, t.route_blocked);
        }
        if said(Answer::Silent) {
            note(ui, t.servers_silent);
        }
        if differ(&self.servers) {
            note(ui, t.servers_differ);
        }
    }

    fn door(&mut self, ui: &mut Ui, lang: Lang) {
        let t = lang.t();
        title(ui, t.door, t.door_help);
        let place = place(&self.target);
        let able = self.looking.is_none() && place.is_some();
        if entry(ui, &mut self.target, t.door_target, t.door_ask, able)
            && let Some((host, port)) = place
        {
            let (tell, answer) = channel();
            let (look, ctx, wanted) = (self.look, ui.ctx().clone(), host.clone());
            thread::spawn(move || {
                let _ = tell.send(look(&wanted, port));
                ctx.request_repaint();
            });
            self.looking = Some(answer);
            self.visit = Some(Visit {
                host,
                port,
                seen: None,
            });
        }
        let Some(Visit { host, port, seen }) = &self.visit else {
            return;
        };
        let why = match seen {
            Some(_) => t.route_unknown,
            None if self.looking.is_some() => t.checking,
            None => UNKNOWN,
        };
        let Some(Some(seen)) = seen else {
            ui.label(format!("{host}: {why}"));
            return;
        };
        let address = seen.address.to_string();
        let address = match address == *host {
            true => address,
            false => format!("{host} ({address})"),
        };
        fact(ui, t.address, address);
        let answer = match seen.port {
            Door::Open(time) => {
                let time = duration(time.as_micros() as u64, lang);
                t.door_open.replace("{time}", &time)
            }
            Door::Closed => t.door_closed.into(),
            Door::Silent => t.door_silent.into(),
            Door::Blocked => t.route_blocked.into(),
        };
        fact(
            ui,
            &t.door_port.replace("{port}", &port.to_string()),
            answer,
        );
        let Some(certificate) = &seen.certificate else {
            if matches!(seen.port, Door::Open(_)) {
                note(ui, t.door_bare);
            }
            return;
        };
        let chain = &certificate.chain;
        fact(
            ui,
            t.certificate,
            chain.first().cloned().unwrap_or_default(),
        );
        fact(ui, t.certificate_issuer, certificate.issuer.clone());
        let until = certificate.until;
        let until = format!("{} {}", day(until, t), date(until).0);
        fact(ui, t.certificate_until, until);
        if chain.len() > 1 {
            fact(ui, t.certificate_chain, chain.join(" → "));
        }
        let root = chain.last().map_or(UNKNOWN, String::as_str);
        match certificate.trust {
            Trust::Public => {}
            Trust::Local => warn(ui, &t.certificate_local.replace("{root}", root)),
            Trust::Unknown => warn(ui, t.certificate_unknown),
            Trust::Bad => warn(ui, t.certificate_bad),
        }
        if !certificate.fits {
            warn(ui, &t.certificate_other.replace("{host}", host));
        }
        if !certificate.in_date {
            warn(ui, t.certificate_date);
        }
        if certificate.trust == Trust::Public && certificate.fits && certificate.in_date {
            ui.add(Label::new(format!("✓ {}", t.certificate_good)).wrap());
        }
    }
}

/// Those of this network, first the one of the way out, and then the public ones.
fn to_ask(adapters: &[AdapterRow]) -> Vec<Server> {
    let mut adapters: Vec<_> = adapters.iter().collect();
    adapters.sort_by_key(|adapter| !adapter.default_route);
    let own = adapters.iter().flat_map(|adapter| {
        let servers = adapter.dns.iter().filter_map(|server| server.parse().ok());
        servers.map(|server| (server, adapter.name.as_str(), true))
    });
    let public = PUBLIC.map(|(server, whose)| (server, whose, false));
    let mut all: Vec<Server> = Vec::new();
    for (address, whose, own) in own.chain(public) {
        // shortcut: an address that only means something in one adapter is not asked, as it comes
        // without the adapter; bring it from the engine if somebody only has those.
        let local = matches!(address, IpAddr::V6(v6) if v6.is_unicast_link_local());
        if !local && all.iter().all(|server| server.address != address) {
            all.push(Server {
                address,
                whose: whose.into(),
                own,
                said: None,
            });
        }
    }
    all
}

/// Filters say that it does not exist, or give an address that leads nowhere.
fn gives(answer: &Answer) -> bool {
    let real = |address: &IpAddr| !address.is_unspecified() && !address.is_loopback();
    matches!(answer, Answer::Found(all) if all.iter().any(real))
}

/// The server of this network that does not give what the public ones do. Quad9 does not count: it
/// has a filter of its own.
fn hiding(servers: &[Server]) -> Option<IpAddr> {
    let public = |server: &&Server| PUBLIC[..2].iter().any(|(one, _)| *one == server.address);
    let given = |server: &Server| {
        server
            .said
            .as_ref()
            .is_some_and(|(answer, _)| gives(answer))
    };
    servers.iter().filter(public).find(|server| given(server))?;
    let hides = |server: &&Server| {
        let said = server.said.as_ref().map(|(answer, _)| answer);
        let says = matches!(said, Some(Answer::Found(_) | Answer::Missing));
        server.own && says && !given(server)
    };
    servers.iter().find(hides).map(|server| server.address)
}

fn differ(servers: &[Server]) -> bool {
    let sorted = |server: &Server| match &server.said {
        Some((answer @ Answer::Found(all), _)) if gives(answer) => {
            let mut all = all.clone();
            all.sort_unstable();
            Some(all)
        }
        _ => None,
    };
    let mut all = servers.iter().filter_map(sorted);
    let first = all.next();
    all.any(|other| Some(other) != first)
}

fn told(answer: &Answer, t: &'static Texts) -> String {
    match answer {
        Answer::Found(all) => match all.as_slice() {
            [] => t.servers_empty.into(),
            [one] => one.to_string(),
            [one, rest @ ..] => format!("{one} (+{})", rest.len()),
        },
        Answer::Missing => t.servers_missing.into(),
        Answer::Refused => t.servers_refused.into(),
        Answer::Silent => t.route_silent.into(),
        Answer::Blocked => t.servers_blocked.into(),
    }
}

/// `None`: it is not an address with a port, or its port is not one.
fn place(target: &str) -> Option<(String, u16)> {
    let (host, port) = split(target);
    let port = match port {
        Some(port) => port.parse().ok().filter(|port| *port > 0)?,
        None if target.trim().starts_with("http://") => 80,
        None => 443,
    };
    (!host.is_empty()).then(|| (host.into(), port))
}

fn warn(ui: &mut Ui, text: &str) {
    let text = RichText::new(format!("{WARNING} {text}")).color(palette(ui).warn);
    ui.add(Label::new(text).wrap());
}

fn note(ui: &mut Ui, text: &str) {
    ui.add(Label::new(RichText::new(text).color(palette(ui).quiet)).wrap());
}

#[cfg(test)]
mod tests {
    use controller_win::certificate::Certificate;
    use egui_kittest::{
        Harness,
        kittest::{NodeT, Queryable},
    };

    use super::*;

    fn found(address: &str) -> Said {
        let all = vec![address.parse().unwrap()];
        (Answer::Found(all), Some(Duration::from_millis(12)))
    }

    fn adapter(name: &str, default_route: bool, dns: &[&str]) -> AdapterRow {
        AdapterRow {
            name: name.into(),
            description: String::new(),
            tunnel: false,
            default_route,
            addresses: vec![],
            gateways: vec![],
            dns: dns.iter().map(|server| server.to_string()).collect(),
            wifi: None,
        }
    }

    fn stage(question: Question, look: Look) -> Harness<'static, Probes> {
        let adapters = [
            adapter("Ethernet", false, &["192.168.1.1", "fe80::1"]),
            adapter("Wi-Fi", true, &["192.168.7.1", "8.8.8.8"]),
        ];
        Harness::builder()
            .with_size([560.0, 900.0])
            .with_context_setup(crate::look::install)
            .build_ui_state(
                move |ui, probes: &mut Probes| probes.show(ui, Some(&adapters), Lang::Es),
                Probes::with(question, look),
            )
    }

    fn press(harness: &mut Harness<Probes>, button: &str) {
        harness.get_by_label(button).click();
        for _ in 0..500 {
            harness.run_steps(1);
            let probes = harness.state();
            if probes.asking.is_none() && probes.looking.is_none() {
                return harness.run_steps(2);
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!("it does not finish");
    }

    #[test]
    fn each_server_is_asked_once_and_its_answer_shown() {
        let mut harness = stage(
            |server, name| {
                assert_eq!(name, "www.example.com");
                match server.to_string().as_str() {
                    "192.168.7.1" => (Answer::Missing, Some(Duration::from_millis(3))),
                    "1.1.1.1" => found("5.6.7.8"),
                    "8.8.8.8" => found("5.6.7.9"),
                    "9.9.9.9" => (Answer::Refused, None),
                    _ => (Answer::Silent, None),
                }
            },
            |_, _| None,
        );
        assert!(
            harness.query_by_label("Cloudflare").is_none(),
            "nothing by itself"
        );
        harness.state_mut().name = " https://www.example.com/a ".into();
        press(&mut harness, "Comparar");
        let asked = |harness: &Harness<Probes>| {
            let servers = harness.state().servers.iter();
            let servers = servers.map(|server| (server.address.to_string(), server.own));
            servers.collect::<Vec<_>>()
        };
        let expected = [
            ("192.168.7.1", true),
            ("8.8.8.8", true),
            ("192.168.1.1", true),
            ("1.1.1.1", false),
            ("9.9.9.9", false),
        ];
        assert_eq!(asked(&harness), expected.map(|(ip, own)| (ip.into(), own)));
        for text in [
            "No existe",
            "5.6.7.8",
            "Con un error",
            "No contesta",
            "Quad9",
        ] {
            harness.get_by_label(text);
        }
        assert_eq!(harness.query_all_by_label("12 ms").count(), 2);
        harness.get_by_label_contains("Tu servidor (192.168.7.1) no da este sitio");
        harness.get_by_label_contains("Que uno no conteste");
        harness.get_by_label_contains("direcciones distintas es normal");
    }

    #[test]
    fn a_site_is_hidden_only_if_the_public_ones_give_it() {
        let server = |address: &str, own, said| Server {
            address: address.parse().unwrap(),
            whose: String::new(),
            own,
            said: Some(said),
        };
        let missing = || (Answer::Missing, None);
        let hidden = |mine: Said, public: Said, quad9: Said| {
            let servers = [
                server("10.0.0.1", true, mine),
                server("1.1.1.1", false, public),
                server("9.9.9.9", false, quad9),
            ];
            hiding(&servers).is_some()
        };
        assert!(hidden(missing(), found("5.6.7.8"), missing()));
        assert!(hidden(found("0.0.0.0"), found("5.6.7.8"), missing()));
        assert!(hidden(
            (Answer::Found(vec![]), None),
            found("5.6.7.8"),
            missing()
        ));
        assert!(!hidden(found("5.6.7.8"), found("5.6.7.8"), missing()));
        assert!(!hidden(missing(), missing(), missing()));
        // It has said nothing: it does not hide it.
        assert!(!hidden((Answer::Silent, None), found("5.6.7.8"), missing()));
    }

    fn seen(change: fn(&mut Certificate)) -> Option<Seen> {
        let mut certificate = Certificate {
            chain: vec!["example.com".into(), "Middle CA".into(), "Root CA".into()],
            issuer: "Middle CA".into(),
            until: 155_592,
            trust: Trust::Public,
            fits: true,
            in_date: true,
        };
        change(&mut certificate);
        Some(Seen {
            address: "93.184.216.34".parse().unwrap(),
            port: Door::Open(Duration::from_millis(12)),
            certificate: Some(certificate),
        })
    }

    #[test]
    fn the_certificate_says_who_may_be_reading() {
        let show = |look: Look| {
            let mut harness = stage(|_, _| (Answer::Silent, None), look);
            press(&mut harness, "Mirar");
            harness
        };
        let harness = show(|host, port| {
            assert_eq!((host, port), ("www.example.com", 443));
            seen(|_| ())
        });
        for text in [
            "www.example.com (93.184.216.34)",
            "Puerto 443",
            "Abierto, 12 ms",
            "Middle CA",
            "example.com → Middle CA → Root CA",
            "31 dic 2026",
        ] {
            harness.get_by_label(text);
        }
        harness.get_by_label_contains("✓ Es de ese sitio");
        assert!(harness.query_by_label_contains(WARNING).is_none());

        let cases: [(Look, &str); 5] = [
            (
                |_, _| seen(|it| it.trust = Trust::Local),
                "instalado en este equipo (Root CA)",
            ),
            (
                |_, _| seen(|it| it.trust = Trust::Unknown),
                "no conoce a quien lo firma",
            ),
            (
                |_, _| seen(|it| it.trust = Trust::Bad),
                "no lo da por bueno",
            ),
            (
                |_, _| seen(|it| it.fits = false),
                "y no para www.example.com",
            ),
            (|_, _| seen(|it| it.in_date = false), "fuera de fecha"),
        ];
        for (look, text) in cases {
            let harness = show(look);
            harness.get_by_label_contains(text);
            assert!(harness.query_by_label_contains("✓").is_none(), "{text}");
        }

        show(|_, _| None).get_by_label("www.example.com: no se encuentra");
        let closed = show(|_, _| {
            let mut seen = seen(|_| ())?;
            (seen.port, seen.certificate) = (Door::Closed, None);
            Some(seen)
        });
        closed.get_by_label_contains("Cerrado");
        assert!(
            closed
                .query_by_label_contains("ningún certificado")
                .is_none()
        );
    }

    #[test]
    fn it_only_looks_at_a_real_port() {
        for (written, expected) in [
            ("example.com", Some(("example.com", 443))),
            ("http://example.com/a", Some(("example.com", 80))),
            ("https://example.com:8443/", Some(("example.com", 8443))),
            ("[2001:db8::1]:993", Some(("2001:db8::1", 993))),
            ("example.com:web", None),
            ("example.com:0", None),
            ("example.com:70000", None),
            ("  ", None),
        ] {
            let expected = expected.map(|(host, port)| (host.to_string(), port));
            assert_eq!(place(written), expected, "{written}");
        }
        let mut harness = stage(|_, _| (Answer::Silent, None), |_, _| None);
        harness.state_mut().target = "example.com:web".into();
        harness.run_steps(2);
        assert!(harness.get_by_label("Mirar").accesskit_node().is_disabled());
    }
}
