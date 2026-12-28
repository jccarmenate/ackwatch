//! QUIC. All of it is encrypted, but the key of what the client says first is in the packet itself.

use std::{collections::BTreeMap, ops::Range};

use crate::{
    Field, Packet, Reading,
    cipher::{Aes, hmac},
};

/// What is kept of what a client says first. It takes one or two packets.
const MOST: usize = 16 << 10;
/// What each piece takes besides its bytes, roughly.
const OVERHEAD: usize = 64;
/// The number of the second version.
const SECOND: u32 = 0x6b33_43cf;

/// What the client says first: it may come in pieces, out of order and in several packets.
#[derive(Debug, Clone, Default)]
pub struct Greeting(BTreeMap<usize, Vec<u8>>);

impl Greeting {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn join(&mut self, other: &Self) {
        for (at, piece) in &other.0 {
            self.add(*at, piece);
        }
    }

    fn add(&mut self, at: usize, piece: &[u8]) {
        let held: usize = self.0.values().map(|held| held.len() + OVERHEAD).sum();
        let longer = self.0.get(&at).is_none_or(|old| old.len() < piece.len());
        if longer && !piece.is_empty() && held + piece.len() + OVERHEAD <= MOST {
            self.0.insert(at, piece.to_vec());
        }
    }

    /// The site it asks for, and all it says, as far as there is no gap.
    fn read(&self) -> Option<(String, Vec<Field>)> {
        let mut said = Vec::new();
        for (at, piece) in &self.0 {
            let Some(old) = said.len().checked_sub(*at) else {
                break;
            };
            said.extend(piece.get(old..).unwrap_or_default());
        }
        let mut reading = Reading {
            data: said.first().filter(|kind| **kind == 1).and(Some(&said))?,
            packet: Packet::default(),
        };
        reading.layer("QUIC", 0..said.len());
        let site = reading.hello(0, said.len(), true)?;
        Some((site, reading.packet.layers.pop()?.fields))
    }

    pub fn site(&self) -> Option<String> {
        Some(self.read()?.0)
    }

    /// Adds it to one of its packets. Whether the site is known.
    pub fn tell(&self, packet: &mut Packet) -> bool {
        let Some((site, fields)) = self.read() else {
            return false;
        };
        packet.info = format!("{} {site}", packet.info);
        if let Some(layer) = packet.layers.last_mut() {
            // Decrypted, each thing has no place of its own.
            let at = layer.fields.last().map_or(0..0, |field| field.at.clone());
            let here = |field| Field {
                at: at.clone(),
                ..field
            };
            layer.fields.extend(fields.into_iter().map(here));
        }
        true
    }
}

impl Reading<'_> {
    /// Without its keys, only what goes outside. `asks`: it goes to the server.
    pub(crate) fn quic(&mut self, start: usize, asks: bool) -> Option<()> {
        self.layer("QUIC", start..self.data.len());
        self.packet.info = "Protected".into();
        let first = self.u8(start)?;
        if first & 0x80 == 0 {
            return Some(());
        }
        let version = self.u32(start + 1)?;
        let mut kind = first >> 4 & 3;
        if version == SECOND {
            kind = (kind + 3) % 4;
        }
        let kind = match (version, kind) {
            (0, _) => "Version negotiation",
            (_, 0) => "Initial",
            (_, 1) => "0-RTT",
            (_, 2) => "Handshake",
            _ => "Retry",
        };
        self.packet.info = kind.into();
        self.field("Type", kind, start..start + 1);
        let shown = if version == SECOND { 2 } else { version };
        self.field("Version", shown, start + 1..start + 5);
        let mut at = start + 5;
        let mut server: &[u8] = &[];
        for name in ["Destination ID", "Source ID"] {
            let length = usize::from(self.u8(at)?);
            let id = self.bytes(at + 1, length)?;
            if name == "Destination ID" {
                server = id;
            }
            let id: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
            self.field(name, id, at + 1..at + 1 + length);
            at += 1 + length;
        }
        if kind == "Initial" && asks {
            let token = self.number(&mut at)?;
            at = at.checked_add(token)?;
            let length = self.number(&mut at)?;
            self.bytes(at, length)?;
            let said = self.open(version, server, start, at..at + length)?;
            self.packet.greeting = pieces(&said);
            if !self.packet.greeting.is_empty() {
                self.field("Message", "Client hello", at..at + length);
            }
        }
        Some(())
    }

    /// Its first two bits say how long it is.
    fn number(&self, at: &mut usize) -> Option<usize> {
        let first = self.u8(*at)?;
        let length = 1 << (first >> 6);
        let rest = self.bytes(*at + 1, length - 1)?.iter();
        *at += length;
        let all = rest.fold(u64::from(first & 0x3f), |all, byte| {
            all << 8 | u64::from(*byte)
        });
        all.try_into().ok()
    }

    /// RFC 9001, 5: `at` is the number of the packet and what is encrypted.
    fn open(&self, version: u32, id: &[u8], start: usize, at: Range<usize>) -> Option<Vec<u8>> {
        let (salt, name) = match version {
            1 => (0x3876_2cf7_f559_34b3_4d17_9ae6_a4c8_0cad, "quic"),
            SECOND => (0x0ded_e3de_f700_a6db_8193_81be_6e26_9dcb, "quicv2"),
            _ => return None,
        };
        let rest: u32 = if version == 1 {
            0xccbb_7f0a
        } else {
            0xf9bd_2ed9
        };
        let salt = [&u128::to_be_bytes(salt)[..], &rest.to_be_bytes()].concat();
        let secret = derive::<32>(&hmac(&salt, id), "client in");
        let key = Aes::new(derive(&secret, &format!("{name} key")));
        let mut nonce: [u8; 12] = derive(&secret, &format!("{name} iv"));
        let hidden = Aes::new(derive(&secret, &format!("{name} hp")));

        let mask = hidden.encrypt(self.array(at.start + 4)?);
        let mut outside = self.bytes(start, at.start - start)?.to_vec();
        outside[0] ^= mask[0] & 0xf;
        let length = usize::from(outside[0] & 3) + 1;
        let number = self.bytes(at.start, length)?.iter().zip(&mask[1..]);
        outside.extend(number.map(|(byte, mask)| byte ^ mask));
        // The first ones are never so many that some of it is left out.
        let number = &outside[outside.len() - length..];
        for (byte, number) in nonce[12 - length..].iter_mut().zip(number) {
            *byte ^= number;
        }
        key.open(nonce, &outside, self.data.get(at.start + length..at.end)?)
    }
}

/// HKDF-Expand-Label, with nothing else.
fn derive<const N: usize>(secret: &[u8], name: &str) -> [u8; N] {
    let name = format!("tls13 {name}");
    let mut label = vec![0, N as u8, name.len() as u8];
    label.extend(name.as_bytes());
    label.extend([0, 1]);
    let mut key = [0; N];
    key.copy_from_slice(&hmac(secret, &label)[..N]);
    key
}

/// What of it is said, and not about the connection.
fn pieces(said: &[u8]) -> Greeting {
    let mut greeting = Greeting::default();
    let reading = Reading {
        data: said,
        packet: Packet::default(),
    };
    let mut at = 0;
    let mut next = || {
        // What fills it up is most of it.
        at += said
            .get(at..)?
            .iter()
            .take_while(|byte| **byte == 0)
            .count();
        let kind = reading.number(&mut at)?;
        match kind {
            1 => {}
            2 | 3 => {
                let [_, _, more, _] = [(); 4].map(|()| reading.number(&mut at));
                for _ in 0..more?
                    .checked_mul(2)?
                    .checked_add(if kind == 3 { 3 } else { 0 })?
                {
                    reading.number(&mut at)?;
                }
            }
            6 => {
                let (from, length) = (reading.number(&mut at)?, reading.number(&mut at)?);
                greeting.add(from, reading.bytes(at, length)?);
                at += length;
            }
            _ => return None,
        }
        Some(())
    };
    while next().is_some() {}
    greeting
}
