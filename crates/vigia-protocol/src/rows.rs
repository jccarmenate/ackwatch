//! Las filas de cada vista.

use serde::{Deserialize, Serialize};

/// El PID solo no identifica: Windows los reutiliza.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProcessKey {
    pub pid: u32,
    pub started_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessRow {
    pub key: ProcessKey,
    pub depth: u16,
    pub name: String,
    pub path: Option<String>,
    pub user: Option<String>,
    pub services: Vec<String>,
    pub signature: Signature,
    pub state: RowState,
    pub down_rate: Option<u64>,
    pub up_rate: Option<u64>,
    pub down_bytes: Option<u64>,
    pub up_bytes: Option<u64>,
    pub connections: u32,
    pub ports: u32,
    /// Bajada y subida sumadas, una muestra por segundo.
    pub spark: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectionRow {
    pub id: u64,
    pub process: Option<ProcessKey>,
    pub process_name: Option<String>,
    pub proto: Proto,
    pub local: Endpoint,
    pub remote: Endpoint,
    pub tcp_state: Option<TcpState>,
    pub state: RowState,
    pub scope: Scope,
    pub first_seen_ms: u64,
    pub down_bytes: Option<u64>,
    pub up_bytes: Option<u64>,
    pub rtt_us: Option<u32>,
    pub retransmits: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortRow {
    pub process: Option<ProcessKey>,
    pub process_name: Option<String>,
    pub proto: Proto,
    pub address: String,
    pub port: u16,
    pub exposure: Exposure,
    pub state: RowState,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FirewallRow {
    pub path: String,
    pub name: String,
    pub status: AppStatus,
    /// Su último intento bloqueado. `None`: ninguno desde que se abrió Vigía.
    pub remote: Option<Endpoint>,
    pub last_ms: Option<u64>,
    pub attempts: u64,
    pub signature: Signature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppStatus {
    Pending,
    Allowed,
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Endpoint {
    pub ip: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub status: SignatureStatus,
    pub signer: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    Pending,
    Valid,
    Unsigned,
    Invalid,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RowState {
    Normal,
    New,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Network,
    Tunnel,
    Loopback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    /// Solo acepta conexiones de este equipo.
    Local,
    /// Escucha en la red; el firewall puede estar bloqueándolo.
    Exposed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpState {
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    Closed,
}
