//! What a packet says, layer by layer. It comes from the network: nothing in it can be trusted.
#![forbid(unsafe_code)]

mod application;
mod cipher;
mod network;
mod quic;

use std::{net::IpAddr, ops::Range};

pub use quic::Greeting;

/// How each packet starts, with the numbers of the capture files.
pub const LOOPBACK: u32 = 0;
pub const ETHERNET: u32 = 1;
pub const RAW_IP: u32 = 101;

#[derive(Debug, Clone, Default)]
pub struct Packet {
    /// The innermost one that is known. Empty: none is.
    pub protocol: &'static str,
    pub source: Option<IpAddr>,
    pub destination: Option<IpAddr>,
    pub ports: Option<Ports>,
    /// It asks for a new connection.
    pub opens: bool,
    /// Of what is sent by TCP, which piece this is.
    pub segment: Option<Segment>,
    /// Which bytes are what one program says to the other.
    pub payload: Range<usize>,
    pub info: String,
    /// What it has of how a QUIC connection begins.
    pub greeting: Greeting,
    pub layers: Vec<Layer>,
    /// It ends before its headers do.
    pub cut: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Ports {
    /// Otherwise, UDP.
    pub tcp: bool,
    pub source: u16,
    pub destination: u16,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Segment {
    /// The number of its first byte.
    pub sequence: u32,
    /// The next one expected from the other side: it has all those before it.
    pub answered: Option<u32>,
    /// It asks for a connection, or accepts it.
    pub opens: bool,
    /// It has nothing more to say.
    pub ends: bool,
    /// It ends the connection at once.
    pub cuts: bool,
    /// How much more fits in whoever sends it. While opening, or not, it may be scaled: only the
    /// zero says something by itself.
    pub window: u16,
}

#[derive(Debug, Clone)]
pub struct Layer {
    pub name: &'static str,
    /// Which bytes of the packet it takes.
    pub at: Range<usize>,
    pub fields: Vec<Field>,
}

#[derive(Debug, Clone)]
pub struct Field {
    pub name: &'static str,
    pub value: String,
    pub at: Range<usize>,
}

pub fn dissect(link: u32, data: &[u8]) -> Packet {
    let mut reading = Reading {
        data,
        packet: Packet::default(),
    };
    let whole = match link {
        ETHERNET => reading.ethernet(),
        LOOPBACK => reading.loopback(),
        RAW_IP => reading.ip(0),
        _ => Some(()),
    };
    reading.packet.cut = whole.is_none();
    reading.packet
}

/// The site asked for at the beginning of a TLS conversation. In one packet it may not fit.
pub fn site(said: &[u8]) -> Option<String> {
    let mut reading = Reading {
        data: said,
        packet: Packet::default(),
    };
    reading.tls(0);
    let mut fields = reading
        .packet
        .layers
        .into_iter()
        .flat_map(|layer| layer.fields);
    Some(fields.find(|field| field.name == "Server name")?.value)
}

/// What a name server answers to a question: how it went (0 is well, 3 that there is no such name)
/// and the addresses. `None`: it is not the answer to that one.
pub fn answer(question: &[u8], said: &[u8]) -> Option<(u8, Vec<IpAddr>)> {
    let reading = Reading {
        data: said,
        packet: Packet::default(),
    };
    let asked = question.get(12..)?;
    let same = reading.array::<2>(0)? == [question[0], question[1]]
        && (reading.bytes(12, asked.len())?).eq_ignore_ascii_case(asked);
    let flags = reading.u16(2)?;
    if !same || flags & 0x8000 == 0 {
        return None;
    }
    Some(((flags & 0xf) as u8, reading.addresses(question.len())))
}

/// Each layer returns `None` if the bytes run out before it ends.
struct Reading<'a> {
    data: &'a [u8],
    packet: Packet,
}

impl<'a> Reading<'a> {
    fn bytes(&self, at: usize, length: usize) -> Option<&'a [u8]> {
        self.data.get(at..at.checked_add(length)?)
    }

    fn array<const N: usize>(&self, at: usize) -> Option<[u8; N]> {
        self.bytes(at, N)?.try_into().ok()
    }

    fn u8(&self, at: usize) -> Option<u8> {
        self.data.get(at).copied()
    }

    fn u16(&self, at: usize) -> Option<u16> {
        self.array(at).map(u16::from_be_bytes)
    }

    fn u32(&self, at: usize) -> Option<u32> {
        self.array(at).map(u32::from_be_bytes)
    }

    fn layer(&mut self, name: &'static str, at: Range<usize>) {
        self.packet.protocol = name;
        let fields = Vec::new();
        self.packet.layers.push(Layer { name, at, fields });
    }

    /// In the last layer.
    fn field(&mut self, name: &'static str, value: impl ToString, at: Range<usize>) {
        if let Some(layer) = self.packet.layers.last_mut() {
            let value = value.to_string();
            layer.fields.push(Field { name, value, at });
        }
    }
}

/// Text from the network, without what would break a line or a screen.
fn clean(text: &[u8]) -> String {
    let text = String::from_utf8_lossy(text);
    text.replace(char::is_control, "·")
}
