//! Lo que el motor necesita del sistema. `vigia-win` lo implementa con Windows.

use std::net::{IpAddr, SocketAddr};

use vigia_protocol::{Proto, TcpState};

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
