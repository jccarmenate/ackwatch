//! Todo lo que toca Windows. Implementa los traits de fuentes de `vigia-engine`.

use std::{collections::HashMap, io, net::SocketAddr, sync::Arc};

use vigia_engine::system::{
    Adapter, Counters, Coverage, EventSink, ProcessInfo, Socket, SystemSource, TcpStats, Verifier,
};
use vigia_protocol::Level;

pub mod adapters;
pub mod desktop;
pub mod elevation;
pub mod etw;
pub mod firewall;
mod folders;
pub mod install;
pub mod process;
pub mod services;
pub mod signature;
pub mod single;
pub mod tables;
pub mod tcp_stats;

use etw::EtwSession;
use windows::Win32::Globalization::{GetLocaleInfoEx, GetUserDefaultUILanguage, LOCALE_SLIST};

/// El separador de listas de la región del usuario, el que espera Excel en un CSV.
pub fn list_separator() -> char {
    let mut text = [0; 8];
    // SAFETY: escribe como mucho lo que mide el búfer.
    let len = unsafe { GetLocaleInfoEx(None, LOCALE_SLIST, Some(&mut text)) };
    let first = text.first().filter(|_| len > 1);
    first
        .and_then(|unit| char::from_u32((*unit).into()))
        .unwrap_or(',')
}

/// Si Windows está en español, de cualquier país.
pub fn speaks_spanish() -> bool {
    // SAFETY: no recibe nada. Los 10 bits bajos son el idioma y el resto, el país.
    unsafe { GetUserDefaultUILanguage() & 0x3ff == 0x0a }
}

/// Este equipo.
#[derive(Default)]
pub struct WindowsSource {
    etw: Option<EtwSession>,
    /// Lo ya leído de cada proceso, por PID e inicio: no cambia, y leerlo cuesta.
    known: HashMap<(u32, u64), ProcessInfo>,
}

impl WindowsSource {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SystemSource for WindowsSource {
    fn start(&mut self, sink: EventSink) -> Coverage {
        match EtwSession::start(sink) {
            Ok(session) => {
                self.etw = Some(session);
                Coverage {
                    level: Level::Full,
                    reason: None,
                }
            }
            Err(reason) => Coverage {
                level: Level::Basic,
                reason: Some(reason),
            },
        }
    }

    fn processes(&mut self) -> io::Result<Vec<ProcessInfo>> {
        let mut processes = process::list()?;
        let mut known = HashMap::with_capacity(processes.len());
        for process in &mut processes {
            let key = (process.pid, process.started_ms);
            match self.known.remove(&key) {
                Some(info) => *process = info,
                None => process::enrich(process),
            }
            if process.path.is_some() {
                known.insert(key, process.clone());
            }
        }
        self.known = known;
        Ok(processes)
    }

    fn sockets(&mut self) -> io::Result<Vec<Socket>> {
        tables::sockets()
    }

    fn adapters(&mut self) -> io::Result<Vec<Adapter>> {
        adapters::adapters()
    }

    fn counters(&mut self) -> io::Result<Counters> {
        adapters::counters()
    }

    fn services(&mut self) -> io::Result<HashMap<u32, Vec<String>>> {
        services::by_pid()
    }

    fn tcp_stats(&mut self, flows: &[(SocketAddr, SocketAddr)]) -> Vec<Option<TcpStats>> {
        tcp_stats::read(flows)
    }

    fn lost_events(&self) -> u64 {
        self.etw.as_ref().map_or(0, EtwSession::lost_events)
    }

    fn verifier(&self) -> Verifier {
        Arc::new(signature::verify)
    }
}
