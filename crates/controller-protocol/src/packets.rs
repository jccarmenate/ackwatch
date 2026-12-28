//! Captured packets.

use serde::{Deserialize, Serialize};

use crate::{Place, ProcessKey};

/// They answer like `CaptureStatus`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum CaptureCommand {
    /// What there was is kept, and the new goes after it.
    Start {
        adapter: String,
        /// Only what it lets through, in the language of Npcap, which is needed. Empty: everything.
        filter: String,
        /// Where what no longer fits in memory goes, instead of being lost.
        keep: Option<Keep>,
    },
    Stop,
    /// Forgets the packets.
    Clear,
    /// The packets of a file, instead of the ones there were. If it cannot be read, those stay.
    Open {
        path: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keep {
    /// The folder, and how the names of the files begin.
    pub start: String,
    /// Beyond this, the oldest of its files are deleted.
    pub most_bytes: u64,
}

/// What there is to capture with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureMeans {
    #[default]
    Nothing,
    Npcap,
    /// What Windows brings: neither filters nor sees what goes from this machine to itself.
    Windows,
    /// The same, but this copy needs administrator.
    Elevate,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CaptureStatus {
    pub means: CaptureMeans,
    pub running: bool,
    /// It captures no more, but it is still writing what is left. Meanwhile it is `running`.
    pub stopping: bool,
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
    /// That is because the filter is not understood.
    pub bad_filter: bool,
    /// That is because another program is capturing with what Windows brings.
    pub busy: bool,
    /// The one the packets come from, if they were not captured here. While `running`, it is being
    /// read.
    pub file: Option<Box<CaptureFile>>,
    /// What this capture, or the last one, has left on disk. `None`: it was not asked to.
    pub disk: Option<Box<CaptureDisk>>,
    /// There are packets that are nowhere else.
    pub unsaved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureFile {
    pub path: String,
    /// Why not all of it is here.
    pub short: Option<Short>,
    /// Those with what was captured just before and just after, if it is part of a long capture.
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureDisk {
    pub bytes: u64,
    /// The oldest had to be deleted.
    pub gone: bool,
    /// Why nothing else is written. It goes on in memory.
    pub problem: Option<String>,
    /// That is because there is no room.
    pub full: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Short {
    /// There is more in it.
    Beginning,
    /// It is cut or damaged from there on.
    Damaged,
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
    pub conversation: Option<u32>,
    pub issue: Option<Issue>,
    /// Which of the `marks` of the query.
    pub mark: Option<u8>,
}

/// What a packet says that went wrong. Only over TCP: the rest does not number what it sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Issue {
    /// It had already been sent.
    Repeated,
    /// Something before it has not been seen: lost, late or not captured.
    Missing,
    /// The same, when the capture is known to have lost packets by itself.
    NotCaptured,
    /// It asks again for a connection, and nobody has answered.
    NoAnswer,
    /// The connection asked for is not wanted.
    Refused,
    /// It ends the connection without waiting for the other side.
    Cut,
}

impl Issue {
    pub fn name(self, spanish: bool) -> &'static str {
        match (self, spanish) {
            (Self::Repeated, true) => "Repetido",
            (Self::Repeated, false) => "Repeated",
            (Self::Missing | Self::NotCaptured, true) => "Falta algo antes",
            (Self::Missing | Self::NotCaptured, false) => "Gap before",
            (Self::NoAnswer, true) => "Sin respuesta",
            (Self::NoAnswer, false) => "No answer",
            (Self::Refused, true) => "Rechazada",
            (Self::Refused, false) => "Refused",
            (Self::Cut, true) => "Cortada",
            (Self::Cut, false) => "Cut off",
        }
    }
}

/// The packets of a while, added up.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Moment {
    /// The place in the list of the first of them.
    pub row: u32,
    pub packets: u32,
    /// Like those of `TrafficRow`, the bytes too.
    pub losses: u32,
    pub down_bytes: u64,
    pub up_bytes: u64,
    pub bytes: u64,
}

/// Packets added up. What does not apply to the kind of sum is empty.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrafficRow {
    pub conversation: Option<u32>,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub path: Option<String>,
    pub services: Vec<String>,
    /// The two ends, with their ports. The first one began, as far as is known.
    pub local: Option<String>,
    pub remote: Option<String>,
    /// Of the remote one.
    pub place: Option<Place>,
    pub protocol: String,
    pub packets: u32,
    /// How many of them were repeated, or came with something missing before.
    pub losses: u32,
    /// Together they may be less than `bytes`: not every packet says which way it goes.
    pub down_bytes: u64,
    pub up_bytes: u64,
    pub bytes: u64,
    pub duration_us: u64,
}

/// What one side said until the other one spoke.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TalkPart {
    /// By the one that began.
    pub sent: bool,
    /// How many bytes were said right before it that were not captured.
    pub missing: u64,
    pub data: Vec<u8>,
}

/// From where it is encrypted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealed {
    /// The first part that is.
    pub from: u32,
    pub protocol: String,
    /// The site that was asked for.
    pub host: Option<String>,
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
