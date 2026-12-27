//! From the cable to the ports.

use std::net::{IpAddr, Ipv4Addr};

use crate::{Ports, Reading, Segment};

const IPV4: u16 = 0x0800;
const IPV6: u16 = 0x86dd;
const ARP: u16 = 0x0806;
const VLAN: [u16; 2] = [0x8100, 0x88a8];

impl Reading<'_> {
    pub(crate) fn ethernet(&mut self) -> Option<()> {
        self.array::<14>(0)?;
        self.layer("Ethernet", 0..14);
        self.field("Destination", mac(self.array(0)?), 0..6);
        self.field("Source", mac(self.array(6)?), 6..12);
        let mut kind = self.u16(12)?;
        self.field("Type", format!("0x{kind:04x}"), 12..14);
        let mut at = 14;
        while VLAN.contains(&kind) {
            let tag = self.u16(at)?;
            kind = self.u16(at + 2)?;
            self.layer("VLAN", at..at + 4);
            self.field("Network", tag & 0xfff, at..at + 2);
            self.field("Type", format!("0x{kind:04x}"), at + 2..at + 4);
            at += 4;
        }
        match kind {
            IPV4 | IPV6 => self.ip(at),
            ARP => self.arp(at),
            // Below this it is a length, not a type.
            ..0x0600 => {
                self.packet.info = "802.3".into();
                Some(())
            }
            _ => {
                self.packet.info = format!("type=0x{kind:04x}");
                Some(())
            }
        }
    }

    pub(crate) fn loopback(&mut self) -> Option<()> {
        self.array::<4>(0)?;
        self.layer("Loopback", 0..4);
        self.ip(4)
    }

    /// The version it carries inside: what announced it may not say it the same way.
    pub(crate) fn ip(&mut self, at: usize) -> Option<()> {
        match self.u8(at)? >> 4 {
            4 => self.ipv4(at),
            6 => self.ipv6(at),
            _ => Some(()),
        }
    }

    fn arp(&mut self, at: usize) -> Option<()> {
        self.array::<28>(at)?;
        self.layer("ARP", at..at + 28);
        let operation = self.u16(at + 6)?;
        let (from, to) = (self.array::<4>(at + 14)?, self.array::<4>(at + 24)?);
        let (from, to) = (Ipv4Addr::from(from), Ipv4Addr::from(to));
        let sender = mac(self.array(at + 8)?);
        self.field("Operation", operation, at + 6..at + 8);
        self.field("Source hardware", &sender, at + 8..at + 14);
        self.field("Source", from, at + 14..at + 18);
        let target = mac(self.array(at + 18)?);
        self.field("Destination hardware", target, at + 18..at + 24);
        self.field("Destination", to, at + 24..at + 28);
        self.packet.source = Some(from.into());
        self.packet.destination = Some(to.into());
        self.packet.info = match operation {
            1 => format!("Who has {to}?"),
            2 => format!("{from} is at {sender}"),
            _ => format!("operation={operation}"),
        };
        Some(())
    }

    fn ipv4(&mut self, at: usize) -> Option<()> {
        let header = usize::from(self.u8(at)? & 0xf) * 4;
        self.bytes(at, header.max(20))?;
        let length = usize::from(self.u16(at + 2)?);
        // What comes after is padding. A packet the card will split says 0.
        if length >= header.max(20) && at + length < self.data.len() {
            self.data = &self.data[..at + length];
        }
        self.layer("IPv4", at..at + header.max(20));
        self.field("Length", length, at + 2..at + 4);
        self.field("Identification", self.u16(at + 4)?, at + 4..at + 6);
        let fragment = self.u16(at + 6)?;
        let offset = usize::from(fragment & 0x1fff) * 8;
        let flags = match (fragment & 0x4000 != 0, fragment & 0x2000 != 0) {
            (true, _) => "Don't fragment",
            (_, true) => "More fragments",
            _ => "—",
        };
        self.field("Flags", flags, at + 6..at + 7);
        self.field("Fragment offset", offset, at + 6..at + 8);
        self.field("Time to live", self.u8(at + 8)?, at + 8..at + 9);
        let proto = self.u8(at + 9)?;
        self.field("Protocol", name(proto), at + 9..at + 10);
        let (from, to) = (self.array::<4>(at + 12)?, self.array::<4>(at + 16)?);
        self.ends(from.into(), to.into(), at + 12, 4);
        self.transport(proto, offset, at + header.max(20))
    }

    fn ipv6(&mut self, start: usize) -> Option<()> {
        self.array::<40>(start)?;
        let length = usize::from(self.u16(start + 4)?);
        if length > 0 && start + 40 + length < self.data.len() {
            self.data = &self.data[..start + 40 + length];
        }
        self.layer("IPv6", start..start + 40);
        self.field("Length", length, start + 4..start + 6);
        let mut next = self.u8(start + 6)?;
        self.field("Protocol", name(next), start + 6..start + 7);
        self.field("Hop limit", self.u8(start + 7)?, start + 7..start + 8);
        let (from, to) = (self.array::<16>(start + 8)?, self.array::<16>(start + 24)?);
        self.ends(from.into(), to.into(), start + 8, 16);
        let (mut at, mut offset) = (start + 40, 0);
        loop {
            let length = match next {
                0 | 43 | 60 => (usize::from(self.u8(at + 1)?) + 1) * 8,
                44 => {
                    offset = usize::from(self.u16(at + 2)? & 0xfff8);
                    8
                }
                _ => break,
            };
            next = self.u8(at)?;
            self.bytes(at, length)?;
            at += length;
            if offset > 0 {
                break;
            }
        }
        self.transport(next, offset, at)
    }

    /// The addresses, one after the other.
    fn ends(&mut self, from: IpAddr, to: IpAddr, at: usize, size: usize) {
        self.field("Source", from, at..at + size);
        self.field("Destination", to, at + size..at + 2 * size);
        (self.packet.source, self.packet.destination) = (Some(from), Some(to));
    }

    fn transport(&mut self, proto: u8, fragment: usize, at: usize) -> Option<()> {
        if fragment > 0 {
            self.packet.info = format!("{} fragment offset={fragment}", name(proto));
            return Some(());
        }
        match proto {
            1 => self.icmp(at, "ICMP"),
            58 => self.icmp(at, "ICMPv6"),
            6 => self.tcp(at),
            17 => self.udp(at),
            _ => {
                self.packet.info = name(proto);
                Some(())
            }
        }
    }

    fn icmp(&mut self, at: usize, name: &'static str) -> Option<()> {
        let (kind, code) = (self.u8(at)?, self.u8(at + 1)?);
        self.layer(name, at..self.data.len());
        let what = match (name, kind) {
            ("ICMP", 0) | (_, 129) => "Echo reply",
            ("ICMP", 8) | (_, 128) => "Echo request",
            ("ICMP", 3) | ("ICMPv6", 1) => "Destination unreachable",
            ("ICMP", 5) | (_, 137) => "Redirect",
            ("ICMP", 11) | ("ICMPv6", 3) => "Time exceeded",
            ("ICMPv6", 2) => "Packet too big",
            (_, 130) => "Multicast listener query",
            (_, 131 | 143) => "Multicast listener report",
            (_, 133) => "Router solicitation",
            (_, 134) => "Router advertisement",
            (_, 135) => "Neighbor solicitation",
            (_, 136) => "Neighbor advertisement",
            _ => "",
        };
        self.field("Type", format!("{kind} {what}").trim_end(), at..at + 1);
        self.field("Code", code, at + 1..at + 2);
        self.packet.info = match what {
            "" => format!("type={kind} code={code}"),
            _ if what.starts_with("Echo") => {
                let (id, number) = (self.u16(at + 4)?, self.u16(at + 6)?);
                format!("{what} id={id} seq={number}")
            }
            _ if code > 0 => format!("{what} code={code}"),
            _ => what.into(),
        };
        Some(())
    }

    fn ports(&mut self, tcp: bool, at: usize) -> Option<(u16, u16)> {
        let (source, destination) = (self.u16(at)?, self.u16(at + 2)?);
        self.field("Source port", source, at..at + 2);
        self.field("Destination port", destination, at + 2..at + 4);
        self.packet.ports = Some(Ports {
            tcp,
            source,
            destination,
        });
        Some((source, destination))
    }

    fn tcp(&mut self, at: usize) -> Option<()> {
        // The ports go first: with only them, it is already known whose it is.
        self.array::<4>(at)?;
        self.layer("TCP", at..self.data.len().min(at + 20));
        let ports = self.ports(true, at)?;
        self.array::<20>(at)?;
        let header = (usize::from(self.u8(at + 12)?) >> 4).max(5) * 4;
        self.bytes(at, header)?;
        if let Some(layer) = self.packet.layers.last_mut() {
            layer.at.end = at + header;
        }
        let (sequence, answered) = (self.u32(at + 4)?, self.u32(at + 8)?);
        let bits = self.u8(at + 13)?;
        let names = ["FIN", "SYN", "RST", "PSH", "ACK", "URG"];
        let on = |bit: &usize| bits & (1 << bit) != 0;
        // In the order they are usually said.
        let flags: Vec<_> = [1, 0, 2, 3, 4, 5]
            .into_iter()
            .filter(on)
            .map(|bit| names[bit])
            .collect();
        let flags = flags.join(" ");
        let window = self.u16(at + 14)?;
        self.field("Sequence", sequence, at + 4..at + 8);
        self.field("Acknowledgment", answered, at + 8..at + 12);
        self.field("Flags", &flags, at + 13..at + 14);
        self.field("Window", window, at + 14..at + 16);
        self.packet.opens = on(&1) && !on(&4);
        self.packet.segment = Some(Segment {
            sequence,
            answered: on(&4).then_some(answered),
            opens: on(&1),
            ends: on(&0),
            cuts: on(&2),
            window,
        });
        let ack = match on(&4) {
            true => format!(" ack={answered}"),
            false => String::new(),
        };
        let data = at + header;
        let length = self.data.len() - data;
        self.packet.payload = data..self.data.len();
        self.packet.info = format!("{flags} seq={sequence}{ack} win={window} len={length}");
        if length > 0 {
            self.over_tcp(ports, data);
        }
        Some(())
    }

    fn udp(&mut self, at: usize) -> Option<()> {
        self.array::<4>(at)?;
        self.layer("UDP", at..self.data.len().min(at + 8));
        let ports = self.ports(false, at)?;
        self.array::<8>(at)?;
        self.field("Length", self.u16(at + 4)?, at + 4..at + 6);
        let length = self.data.len() - (at + 8);
        self.packet.payload = at + 8..self.data.len();
        self.packet.info = format!("len={length}");
        if length > 0 {
            self.over_udp(ports, at + 8);
        }
        Some(())
    }
}

fn mac(address: [u8; 6]) -> String {
    address.map(|byte| format!("{byte:02x}")).join(":")
}

fn name(proto: u8) -> String {
    let name = match proto {
        1 => "ICMP",
        2 => "IGMP",
        6 => "TCP",
        17 => "UDP",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "ICMPv6",
        132 => "SCTP",
        _ => return format!("protocol={proto}"),
    };
    name.into()
}
