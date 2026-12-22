//! El motor: dueño de los datos. No conoce ninguna API de Windows.

pub mod flows;
mod history;
pub mod processes;
pub mod replay;
pub mod source;
pub mod system;

use std::{io::ErrorKind, path::Path};

use vigia_protocol::{Command, ErrorCode, Event, PROTOCOL_VERSION};

use replay::PcapFileSource;
use source::{PacketSource, SourceError};

#[derive(Default)]
pub struct Engine {}

impl Engine {
    pub fn new() -> Self {
        Self::default()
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
            Command::MonitorStatus
            | Command::Query(_)
            | Command::ProcessDetail { .. }
            | Command::ExportCsv { .. } => vec![Event::Error {
                code: ErrorCode::Unavailable,
                message: "el monitor no está en marcha".into(),
            }],
        }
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
