//! Lo que el motor necesita del sistema. `vigia-win` lo implementa con Windows.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use vigia_protocol::{BasicReason, Level, Proto, Signature, TcpState};

use crate::firewall::{Attempt, Presence, Rules};

/// Lo que el sistema avisa en el momento.
#[derive(Debug, Clone, PartialEq)]
pub enum SourceEvent {
    /// `bytes` es 0 al abrir una conexión: da el dueño antes que el primer dato.
    Traffic {
        proto: Proto,
        local: SocketAddr,
        remote: SocketAddr,
        pid: u32,
        received: bool,
        bytes: u32,
    },
    TcpClosed {
        local: SocketAddr,
        remote: SocketAddr,
    },
    ProcessStarted(ProcessInfo),
    ProcessStopped {
        pid: u32,
        started_ms: u64,
    },
}

/// Por identificador de adaptador.
pub type Counters = HashMap<u64, (u64, u64)>;
pub type EventSink = Arc<dyn Fn(SourceEvent) + Send + Sync>;
pub type Verifier = Arc<dyn Fn(&str) -> Signature + Send + Sync>;

/// Hasta dónde llega la vigilancia y, si no es completa, por qué.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Coverage {
    pub level: Level,
    pub reason: Option<BasicReason>,
}

/// Al soltarla deja de vigilar.
pub trait SystemSource: Send {
    /// Empieza a avisar por `sink`, si puede.
    fn start(&mut self, sink: EventSink) -> Coverage;
    fn processes(&mut self) -> io::Result<Vec<ProcessInfo>>;
    fn sockets(&mut self) -> io::Result<Vec<Socket>>;
    fn adapters(&mut self) -> io::Result<Vec<Adapter>>;
    /// Bytes recibidos y enviados por cada adaptador físico desde que arrancó.
    fn counters(&mut self) -> io::Result<Counters>;
    /// Servicios en marcha, por PID.
    fn services(&mut self) -> io::Result<HashMap<u32, Vec<String>>>;
    /// Un resultado por flujo, en el mismo orden.
    fn tcp_stats(&mut self, flows: &[(SocketAddr, SocketAddr)]) -> Vec<Option<TcpStats>>;
    fn lost_events(&self) -> u64;
    /// Comprueba la firma de un fichero. Es lento: se llama desde otro hilo.
    fn verifier(&self) -> Verifier;
}

pub type AttemptSink = Arc<dyn Fn(Attempt) + Send + Sync>;

/// Lo que se pregunta sin tener la pared: puede tardar.
pub struct WallTools {
    pub verifier: Verifier,
    pub presence: Box<dyn Fn(&str) -> Presence + Send>,
    /// Que Vigía se abra con el equipo, para poder avisar.
    pub autostart: Box<dyn Fn(bool) -> io::Result<()> + Send>,
    /// Si simplewall tiene filtros puestos.
    pub simplewall: Box<dyn Fn() -> bool + Send>,
}

/// Los filtros del sistema. Siguen puestos al soltarla y al apagar el equipo.
pub trait Wall: Send {
    /// Si hay permiso para cambiarlos.
    fn available(&self) -> bool;
    /// Reglas para lo básico del sistema, y si vienen activas de fábrica.
    fn windows_rules(&self) -> &'static [(&'static str, bool)];
    /// Sustituye los filtros anteriores: o todos o ninguno.
    fn apply(&mut self, rules: &Rules) -> io::Result<()>;
    fn remove(&mut self) -> io::Result<()>;
    /// Avisa de cada conexión que bloquean estos filtros, mientras no se suelte.
    fn watch(&mut self, sink: AttemptSink) -> io::Result<()>;
    /// Sin nada guardado, las de fábrica.
    fn load(&self) -> io::Result<Rules>;
    fn save(&self, rules: &Rules) -> io::Result<()>;
    fn tools(&self) -> WallTools;
}

/// Una fila de las tablas de conexiones del sistema.
#[derive(Debug, Clone, PartialEq)]
pub struct Socket {
    pub proto: Proto,
    pub local: SocketAddr,
    /// `None`: espera conexiones, o es UDP.
    pub remote: Option<SocketAddr>,
    pub state: Option<TcpState>,
    /// `None`: el sistema ya no sabe de quién es, como en `TIME_WAIT`.
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Adapter {
    pub addresses: Vec<IpAddr>,
    pub tunnel: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TcpStats {
    pub rtt_us: Option<u32>,
    pub retransmits: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub started_ms: u64,
    pub parent_pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub command_line: Option<String>,
    pub user: Option<String>,
}
