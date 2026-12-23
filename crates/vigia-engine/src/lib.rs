//! El motor: dueño de los datos. No conoce ninguna API de Windows.

pub mod firewall;
pub mod flows;
mod history;
pub mod monitor;
pub mod processes;
pub mod replay;
mod runner;
pub mod source;
pub mod system;
mod view;

use std::{io::ErrorKind, path::Path};

use vigia_protocol::{Command, ErrorCode, Event, PROTOCOL_VERSION, Query};

use monitor::Monitor;
use replay::PcapFileSource;
use runner::Runner;
use source::{PacketSource, SourceError};
use system::SystemSource;

#[derive(Default)]
pub struct Engine {
    runner: Option<Runner>,
}

impl Engine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Con el monitor en marcha. Al soltar el motor, se para.
    pub fn with_monitor(source: Box<dyn SystemSource>) -> Self {
        Self {
            runner: Some(Runner::start(source)),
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

    fn export(&self, query: &Query, path: &str, separator: char) -> Vec<Event> {
        let Some(runner) = &self.runner else {
            return vec![unavailable()];
        };
        // El disco puede tardar: se escribe con el monitor ya libre.
        vec![
            match runner.ask(|monitor, now| monitor.csv(query, separator, now)) {
                Ok((csv, rows)) => match std::fs::write(path, csv) {
                    Ok(()) => Event::Exported { rows },
                    Err(error) => error_event(SourceError::Io(error)),
                },
                Err(event) => event,
            },
        ]
    }
}

fn unavailable() -> Event {
    Event::Error {
        code: ErrorCode::Unavailable,
        message: "el monitor no está en marcha".into(),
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
