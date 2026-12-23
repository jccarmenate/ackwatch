//! Comandos y eventos entre el motor y la interfaz.
//!
//! Lo que no se sabe viaja como `null`, nunca como 0. Los `_rate` son bytes por segundo.

mod rows;

use serde::{Deserialize, Serialize};

pub use rows::*;

pub const PROTOCOL_VERSION: u32 = 3;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    Hello {
        protocol: u32,
    },
    OpenCapture {
        path: String,
    },
    MonitorStatus,
    Query(Query),
    ProcessDetail {
        process: ProcessKey,
    },
    /// Exporta todo lo que cumple la consulta: ignora `offset` y `limit`.
    ExportCsv {
        query: Query,
        path: String,
        /// El de la región de quien exporta: con otro, Excel lo abre en una sola columna.
        separator: char,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Query {
    pub view: View,
    pub filter: String,
    pub sort: Option<Sort>,
    /// Limita conexiones y puertos a un proceso.
    pub process: Option<ProcessKey>,
    pub offset: u32,
    pub limit: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Sort {
    pub column: Column,
    pub desc: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum View {
    Processes,
    Connections,
    Ports,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Column {
    Name,
    Pid,
    User,
    Signature,
    DownRate,
    UpRate,
    DownBytes,
    UpBytes,
    Connections,
    Ports,
    Proto,
    Local,
    Remote,
    State,
    Age,
    Rtt,
    Retransmits,
    Address,
    Port,
    Exposure,
}

// Los u64 viajan como números JSON: exactos mientras no pasen de 2^53.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "evt", rename_all = "snake_case")]
pub enum Event {
    Welcome {
        protocol: u32,
        engine_version: String,
    },
    CaptureSummary {
        packets: u64,
        bytes: u64,
        first_ts_us: Option<u64>,
        last_ts_us: Option<u64>,
    },
    MonitorStatus {
        level: Level,
        reason: Option<BasicReason>,
        lost_events: u64,
        /// Lo que pasa por los adaptadores físicos: se sabe también sin administrador.
        down_rate: Option<u64>,
        up_rate: Option<u64>,
        /// La aplicación que más usa la red ahora. `None`: ninguna, o no se mide.
        top: Option<TopProcess>,
        tunnel: bool,
        processes: u32,
        connections: u32,
        ports: u32,
    },
    ProcessRows {
        total: u32,
        offset: u32,
        rows: Vec<ProcessRow>,
    },
    ConnectionRows {
        total: u32,
        offset: u32,
        rows: Vec<ConnectionRow>,
    },
    PortRows {
        total: u32,
        offset: u32,
        rows: Vec<PortRow>,
    },
    ProcessDetail {
        process: Box<ProcessRow>,
        command_line: Option<String>,
        loopback_bytes: Option<u64>,
        /// Una muestra por segundo, la más antigua primero.
        down: Vec<u32>,
        up: Vec<u32>,
    },
    Exported {
        rows: u32,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

/// Lo que se puede hacer con un programa que quiere conectarse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Block,
}

/// Un programa bloqueado que espera respuesta.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Notice {
    pub path: String,
    pub name: String,
    pub signature: Signature,
    pub remote: Endpoint,
    /// `None`: ni TCP ni UDP, como un ping.
    pub proto: Option<Proto>,
    pub inbound: bool,
    /// Cuántos esperan detrás.
    pub more: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopProcess {
    pub name: String,
    /// Bajada más subida.
    pub rate: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Full,
    /// Sin ETW: procesos, conexiones y puertos, pero no bytes.
    Basic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BasicReason {
    NotElevated,
    AlreadyRunning,
    EtwFailed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    ProtocolMismatch,
    NotFound,
    BadFormat,
    Truncated,
    Io,
    /// El monitor no está en marcha.
    Unavailable,
}
