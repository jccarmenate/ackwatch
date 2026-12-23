//! El motor: dueño de los datos. No conoce ninguna API de Windows.

pub mod firewall;
pub mod flows;
pub mod guard;
mod history;
pub mod monitor;
pub mod processes;
pub mod replay;
mod runner;
pub mod source;
pub mod system;
mod view;

use std::{io::ErrorKind, path::Path};

use vigia_protocol::{Command, ErrorCode, Event, PROTOCOL_VERSION, Query, View};

use guard::{CLEAN_EVERY, Guard};
use monitor::Monitor;
use replay::PcapFileSource;
use runner::Runner;
use source::{PacketSource, SourceError};
use system::{SystemSource, Wall};

#[derive(Default)]
pub struct Engine {
    runner: Option<Runner>,
    guard: Option<Guard>,
}

impl Engine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Con el monitor en marcha. Al soltar el motor, se para.
    pub fn with_monitor(source: Box<dyn SystemSource>) -> Self {
        Self {
            runner: Some(Runner::start(source)),
            guard: None,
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
                message: format!("protocolo {protocol}, se esperaba {PROTOCOL_VERSION}"),
            }],
            Command::OpenCapture { path } => match PcapFileSource::open(Path::new(&path)) {
                Ok(source) => summarize(source),
                Err(error) => vec![error_event(error)],
            },
            Command::MonitorStatus => self.ask(|monitor, _| monitor.status()),
            Command::FirewallStatus => self.guard(Guard::status),
            Command::Firewall(command) => self.guard(|guard| guard.command(command)),
            Command::Query(query) if query.view == View::Firewall => {
                self.guard(|guard| guard.query(&query))
            }
            Command::Query(query) => self.ask(|monitor, now| monitor.query(&query, now)),
            Command::ProcessDetail { process } => {
                self.ask(|monitor, now| monitor.detail(process, now))
            }
            Command::ExportCsv {
                query,
                path,
                separator,
            } => self.export(&query, &path, separator),
        }
    }

    fn ask(&self, question: impl FnOnce(&Monitor, u64) -> Event) -> Vec<Event> {
        vec![match &self.runner {
            Some(runner) => runner.ask(question),
            None => unavailable(),
        }]
    }

    fn guard(&self, question: impl FnOnce(&Guard) -> Event) -> Vec<Event> {
        vec![self.guard.as_ref().map_or_else(unavailable, question)]
    }

    fn export(&self, query: &Query, path: &str, separator: char) -> Vec<Event> {
        // El disco puede tardar: se escribe con el monitor ya libre.
        let csv = match (&self.runner, &self.guard) {
            (_, Some(guard)) if query.view == View::Firewall => guard.csv(query, separator),
            (Some(runner), _) => runner.ask(|monitor, now| monitor.csv(query, separator, now)),
            _ => Err(unavailable()),
        };
        vec![match csv {
            Ok((csv, rows)) => match std::fs::write(path, csv) {
                Ok(()) => Event::Exported { rows },
                Err(error) => error_event(SourceError::Io(error)),
            },
            Err(event) => event,
        }]
    }
}

fn unavailable() -> Event {
    Event::Error {
        code: ErrorCode::Unavailable,
        message: "no está en marcha".into(),
    }
}

/// Si la captura se corta, devuelve el resumen de lo leído seguido del error.
fn summarize(mut source: impl PacketSource) -> Vec<Event> {
    let (mut packets, mut bytes) = (0, 0);
    let (mut first_ts_us, mut last_ts_us) = (None, None);
    let error = loop {
        match source.next_packet() {
            Ok(Some(packet)) => {
                packets += 1;
                bytes += u64::from(packet.orig_len);
                // Los paquetes pueden venir desordenados.
                first_ts_us =
                    Some(first_ts_us.map_or(packet.ts_us, |ts: u64| ts.min(packet.ts_us)));
                last_ts_us = last_ts_us.max(Some(packet.ts_us));
            }
            Ok(None) => break None,
            Err(error) => break Some(error_event(error)),
        }
    };
    let summary = Event::CaptureSummary {
        packets,
        bytes,
        first_ts_us,
        last_ts_us,
    };
    std::iter::once(summary).chain(error).collect()
}

fn error_event(error: SourceError) -> Event {
    let (code, message) = match error {
        SourceError::BadFormat => (
            ErrorCode::BadFormat,
            "no es una captura válida o usa un formato no admitido".into(),
        ),
        SourceError::Truncated => (
            ErrorCode::Truncated,
            "la captura está cortada antes del final".into(),
        ),
        SourceError::Io(error) if error.kind() == ErrorKind::NotFound => {
            (ErrorCode::NotFound, "el fichero no existe".into())
        }
        SourceError::Io(error) => (ErrorCode::Io, error.to_string()),
    };
    Event::Error { code, message }
}
