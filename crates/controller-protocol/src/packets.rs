//! Captured packets.

use serde::{Deserialize, Serialize};

use crate::ProcessKey;

/// They answer like `CaptureStatus`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum CaptureCommand {
    /// What there was is kept, and the new goes after it.
    Start {
        adapter: String,
    },
    Stop,
    /// Forgets the packets.
    Clear,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CaptureStatus {
    /// Npcap is installed.
    pub available: bool,
    pub running: bool,
    /// The one it is, or was, listening to.
    pub adapter: Option<String>,
    pub adapters: Vec<CaptureAdapter>,
    pub packets: u32,
    /// They came faster than they could be read.
    pub missed: u64,
    /// The oldest ones, removed to make room.
    pub discarded: u64,
    /// Why it could not start, or stopped.
    pub problem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureAdapter {
    pub id: String,
    /// `None`: what goes from this machine to itself.
    pub name: Option<String>,
    /// What goes to the Internet leaves through it.
    pub default_route: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PacketRow {
    pub id: u64,
    /// In microseconds, since the first one.
    pub at_us: u64,
    pub process: Option<ProcessKey>,
    /// It may be known without knowing which program it was: some are gone too soon.
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub path: Option<String>,
    pub services: Vec<String>,
    /// `None`: it does not say who sends it.
    pub inbound: Option<bool>,
    /// Empty: unknown.
    pub protocol: String,
    /// With the port, if it has one.
    pub source: Option<String>,
    pub destination: Option<String>,
    /// On the wire.
    pub bytes: u32,
    pub info: String,
}

/// `start` and `end` are the bytes of the packet it takes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketLayer {
    pub name: String,
    pub start: u32,
    pub end: u32,
    pub fields: Vec<PacketField>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketField {
    pub name: String,
    pub value: String,
    pub start: u32,
    pub end: u32,
}
