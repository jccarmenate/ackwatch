//! Comandos y eventos entre el motor y la interfaz.

use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    Hello { protocol: u32 },
    OpenCapture { path: String },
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
    Error {
        code: ErrorCode,
        message: String,
    },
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
}
