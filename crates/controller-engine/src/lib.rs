//! The engine: owner of the data. It knows no Windows API.

pub mod alerts;
mod capture;
pub mod check;
pub mod disk;
pub mod firewall;
pub mod flows;
pub mod guard;
mod history;
pub mod inbound;
pub mod journal;
mod losses;
pub mod monitor;
mod names;
pub mod packets;
pub mod parts;
pub mod places;
pub mod processes;
pub mod replay;
pub mod route;
pub mod rule;
mod runner;
pub mod simplewall;
pub mod source;
pub mod system;
mod talk;
pub mod usage;
mod view;

use std::{
    io::{self, ErrorKind},
    path::Path,
    sync::Arc,
    time::Duration,
};

use controller_protocol::{
    AlertCommand, AlertKind, Command, ErrorCode, Event, PROTOCOL_VERSION, Query, View,
};

use capture::Capture;
use guard::{CLEAN_EVERY, Guard};
use monitor::Monitor;
use places::Atlas;
use runner::Runner;
use source::SourceError;
use system::{SystemSource, Wall};

#[derive(Default)]
pub struct Engine {
    runner: Option<Runner>,
    guard: Option<Guard>,
    capture: Capture,
}

impl Engine {
    pub fn new() -> Self {
        Self::default()
    }

    /// With the monitor running. Dropping the engine stops it.
    pub fn with_monitor(source: Box<dyn SystemSource>) -> Self {
        Self {
            runner: Some(Runner::start(source)),
            ..Self::default()
        }
    }

    pub fn with_firewall(self, wall: Box<dyn Wall>) -> Self {
        Self {
            guard: Some(Guard::start(wall, CLEAN_EVERY)),
            ..self
        }
    }

    pub fn handle(&mut self, cmd: Command) -> Vec<Event> {
        match cmd {
            Command::Hello { protocol } if protocol == PROTOCOL_VERSION => vec![Event::Welcome {
                protocol,
                engine_version: env!("CARGO_PKG_VERSION").into(),
            }],
            Command::Hello { protocol } => vec![Event::Error {
                code: ErrorCode::ProtocolMismatch,
                message: format!("protocol {protocol}, expected {PROTOCOL_VERSION}"),
            }],
            Command::CaptureStatus => self.run(|runner| self.capture.status(runner)),
            Command::Capture(command) => {
                let Some(runner) = &self.runner else {
                    return vec![unavailable()];
                };
                match self.capture.command(command, runner) {
                    Ok(()) => vec![self.capture.status(runner)],
                    Err(error) => vec![error_event(error)],
                }
            }
            Command::Packet { id } => vec![self.capture.packets().packet(id)],
            Command::Timeline(query) => vec![self.capture.packets().timeline(&query)],
            Command::Next { query, mark, after } => {
                vec![self.capture.packets().next(&query, &mark, after)]
            }
            Command::Conversation { id } => vec![self.capture.packets().conversation(id)],
            Command::SaveCapture { path } if self.capture.would_lose(Path::new(&path)) => {
                vec![Event::Error {
                    code: ErrorCode::Refused,
                    message: "not all of that file is here".into(),
                }]
            }
            Command::SaveCapture { path } => vec![saved(self.capture.save(path))],
            Command::CaptureSaved => vec![saved(self.capture.saved(Duration::ZERO))],
            Command::Query(query) if query.view == View::Packets => {
                vec![self.capture.packets().query(&query, &self.atlas())]
            }
            Command::MonitorStatus => self.ask(|monitor, _| monitor.status()),
            Command::Network => self.ask(|monitor, _| monitor.network()),
            Command::ProxyFor { url } => self.run(|runner| {
                runner.look_up(url);
                runner.ask(|monitor, _| monitor.network())
            }),
            Command::FindProxies => self.run(|runner| {
                runner.find_proxies();
                runner.ask(|monitor, _| monitor.network())
            }),
            Command::CheckNetwork => self.run(|runner| {
                runner.check_network();
                runner.ask(|monitor, _| monitor.network())
            }),
            Command::Trace { target } => self.run(|runner| {
                runner.trace(target);
                runner.ask(|monitor, _| monitor.network())
            }),
            Command::StopTrace => self.run(|runner| {
                runner.stop_trace();
                runner.ask(|monitor, _| monitor.network())
            }),
            Command::FindWifi => self.run(|runner| {
                runner.find_wifi();
                runner.ask(|monitor, _| monitor.network())
            }),
            Command::PortCheck { port } => self.run(|runner| runner.check_port(port)),
            Command::CloseConnection { id } => self.run(|runner| runner.close(id)),
            Command::FirewallStatus => self.guard(Guard::status),
            Command::Firewall(command) => self.guard(|guard| guard.command(command)),
            Command::QuotaStatus => self.run(|runner| self.quotas(runner)),
            Command::SetQuota { name, quota } => {
                self.account(|monitor| monitor.set_quota(&name, quota))
            }
            Command::Ignore { name, on } => self.account(|monitor| monitor.ignore(&name, on)),
            Command::KeepHistory { on } => self.account(|monitor| monitor.keep_history(on)),
            Command::ClearHistory => self.run(|runner| match runner.clear_history() {
                Ok(()) => self.quotas(runner),
                Err(error) => error_event(SourceError::Io(error)),
            }),
            Command::QuotaSeen { name } => self.run(|runner| {
                runner.change(|monitor| monitor.quota_seen(&name));
                self.quotas(runner)
            }),
            Command::AlertStatus => self.run(|runner| self.alerts(runner)),
            Command::Alerts(command) => {
                self.run(
                    |runner| match runner.change(|monitor| monitor.alert(command)) {
                        Ok(()) => self.alerts(runner),
                        Err(refused) => refused,
                    },
                )
            }
            Command::Query(query) if query.view == View::Firewall => {
                self.guard(|guard| guard.query(&query))
            }
            Command::Query(query) if query.view == View::History => {
                self.run(|runner| runner.history(&query))
            }
            Command::Query(query) => self.ask(|monitor, now| monitor.query(&query, now)),
            Command::ProcessDetail { process } => {
                self.ask(|monitor, now| monitor.detail(process, now))
            }
            Command::Places => self.run(|runner| runner.places.status()),
            Command::UpdatePlaces => self.run(|runner| {
                runner.places.update();
                runner.places.status()
            }),
            Command::KeepListed { on } => self.run(|runner| {
                runner.places.keep_listed(on);
                runner.places.status()
            }),
            Command::ExportCsv { query, separator } => vec![self.export(&query, separator)],
        }
    }

    /// The monitor counts and the firewall blocks: here is where they meet.
    fn quotas(&self, runner: &Runner) -> Event {
        if let Some(guard) = &self.guard {
            let rules = guard.rules();
            if !rules.is_empty() {
                guard.learn(runner.ask(|monitor, _| monitor.known(&rules)));
            }
        }
        let (over, watching, mut notice) = runner.ask(|monitor, _| monitor.quotas());
        if let Some(guard) = &self.guard {
            guard.limit(over);
            if let Some(notice) = &mut notice {
                notice.blocked = notice.quota.block && guard.cuts(&notice.name);
            }
        }
        Event::QuotaStatus { watching, notice }
    }

    /// The firewall already asks who connects: there is no second card for the same.
    fn alerts(&self, runner: &Runner) -> Event {
        loop {
            let status = runner.ask(|monitor, now| monitor.alert_status(now));
            let asked = status.notice.as_ref().filter(|alert| {
                let path = alert.path.as_deref();
                let guard = self.guard.as_ref().zip(path);
                alert.what.kind() == AlertKind::Connected
                    && guard.is_some_and(|(guard, path)| guard.asked(path))
            });
            let Some(id) = asked.map(|alert| alert.id) else {
                return Event::Alerts(Box::new(status));
            };
            if let Err(refused) = runner.change(|monitor| monitor.alert(AlertCommand::Told { id }))
            {
                return refused;
            }
        }
    }

    fn account(&self, edit: impl FnOnce(&mut Monitor) -> Result<(), Event>) -> Vec<Event> {
        self.run(|runner| match runner.change(edit) {
            Ok(()) => self.quotas(runner),
            Err(refused) => refused,
        })
    }

    fn ask(&self, question: impl FnOnce(&Monitor, u64) -> Event) -> Vec<Event> {
        self.run(|runner| runner.ask(question))
    }

    fn run(&self, question: impl FnOnce(&Runner) -> Event) -> Vec<Event> {
        vec![self.runner.as_ref().map_or_else(unavailable, question)]
    }

    fn guard(&self, question: impl FnOnce(&Guard) -> Event) -> Vec<Event> {
        let mut event = self.guard.as_ref().map_or_else(unavailable, question);
        if let Event::Firewall(status) = &mut event
            && let Some(notice) = &mut status.notice
        {
            notice.place = self.atlas().named(&notice.remote);
            let runner = self.runner.as_ref();
            notice.moved = runner.is_some_and(|runner| {
                runner.ask(|monitor, _| monitor.moved(&notice.name, &notice.path))
            });
        }
        vec![event]
    }

    fn atlas(&self) -> Arc<Atlas> {
        let places = self.runner.as_ref().map(|runner| runner.places.atlas());
        places.unwrap_or_default()
    }

    fn export(&self, query: &Query, separator: char) -> Event {
        let csv = match (&self.runner, &self.guard) {
            (_, Some(guard)) if query.view == View::Firewall => guard.csv(query, separator),
            _ if query.view == View::Packets => {
                self.capture.packets().csv(query, separator, &self.atlas())
            }
            (Some(runner), _) if query.view == View::History => {
                runner.history_csv(query, separator)
            }
            (Some(runner), _) => runner.ask(|monitor, now| monitor.csv(query, separator, now)),
            _ => Err(unavailable()),
        };
        match csv {
            Ok((text, rows)) => Event::Csv { text, rows },
            Err(event) => event,
        }
    }
}

fn unavailable() -> Event {
    Event::Error {
        code: ErrorCode::Unavailable,
        message: "not running".into(),
    }
}

/// How saving the packets goes.
fn saved(done: Option<io::Result<u32>>) -> Event {
    match done {
        None => Event::Saving,
        Some(Ok(rows)) => Event::Exported { rows },
        Some(Err(error)) => error_event(SourceError::Io(error)),
    }
}

fn error_event(error: SourceError) -> Event {
    let (code, message) = match error {
        SourceError::BadFormat => (
            ErrorCode::BadFormat,
            "not a valid capture, or it uses an unsupported format".into(),
        ),
        SourceError::Truncated => (
            ErrorCode::Truncated,
            "the capture is cut short before the end".into(),
        ),
        SourceError::Io(error) if error.kind() == ErrorKind::NotFound => {
            (ErrorCode::NotFound, "the file does not exist".into())
        }
        SourceError::Io(error) => (ErrorCode::Io, error.to_string()),
    };
    Event::Error { code, message }
}
