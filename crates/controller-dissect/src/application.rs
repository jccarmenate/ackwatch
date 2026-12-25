//! What programs say to each other. Here running out of bytes is normal: the rest comes in
//! another packet.
//! shortcut: each packet is read on its own; only the site of a TLS conversation is read joined.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::{Reading, clean};

/// As many as are worth listing.
const MAX_RECORDS: usize = 64;

impl Reading<'_> {
    pub(crate) fn over_tcp(&mut self, (from, to): (u16, u16), at: usize) {
        let data = &self.data[at..];
        let web = [
            "GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ",
            "HTTP/1.",
        ];
        let tls = matches!(data, [20..=24, 3, 0..=4, ..]);
        if tls {
            self.tls(at);
        } else if web.iter().any(|start| data.starts_with(start.as_bytes())) {
            self.http("HTTP", at);
        } else if (from == 53 || to == 53) && data.len() > 2 {
            // With its length before it.
            self.dns("DNS", at + 2);
        } else {
            self.data(at);
        }
    }

    pub(crate) fn over_udp(&mut self, (from, to): (u16, u16), at: usize) {
        let on = |port| from == port || to == port;
        if on(53) {
            self.dns("DNS", at);
        } else if on(5353) {
            self.dns("mDNS", at);
        } else if on(5355) {
            self.dns("LLMNR", at);
        } else if on(443) {
            self.quic(at);
        } else if on(67) || on(68) {
            self.dhcp(at);
        } else if on(1900) {
            self.http("SSDP", at);
        } else if on(123) {
            self.layer("NTP", at..self.data.len());
        } else {
            self.data(at);
        }
    }

    /// What is not known how to read, so it can at least be pointed at.
    fn data(&mut self, at: usize) {
        let protocol = self.packet.protocol;
        self.layer("Data", at..self.data.len());
        self.packet.protocol = protocol;
    }

    fn dns(&mut self, name: &'static str, start: usize) -> Option<()> {
        self.layer(name, start..self.data.len());
        let flags = self.u16(start + 2)?;
        self.field(
            "Identification",
            format!("0x{:04x}", self.u16(start)?),
            start..start + 2,
        );
        let (questions, answers) = (self.u16(start + 4)?, self.u16(start + 6)?);
        let mut at = start + 12;
        let mut asked = Vec::new();
        for _ in 0..usize::from(questions).min(MAX_RECORDS) {
            let (host, end) = self.host(start, at)?;
            self.bytes(end, 4)?;
            let what = format!("{} {host}", record(self.u16(end)?));
            self.field("Question", &what, at..end + 4);
            self.packet.info.clone_from(&what);
            asked.push(what);
            at = end + 4;
        }
        let asked = asked.join(", ");
        self.packet.info.clone_from(&asked);
        if flags & 0x8000 == 0 {
            return Some(());
        }
        let error = match flags & 0xf {
            0 => "",
            1 => "FORMERR",
            2 => "SERVFAIL",
            3 => "NXDOMAIN",
            5 => "REFUSED",
            _ => "ERROR",
        };
        if !error.is_empty() {
            self.field("Error", error, start + 3..start + 4);
            self.packet.info = format!("{asked} → {error}");
        }
        let mut found = Vec::new();
        for _ in 0..usize::from(answers).min(MAX_RECORDS) {
            let (host, end) = self.host(start, at)?;
            let (kind, length) = (self.u16(end)?, usize::from(self.u16(end + 8)?));
            let from = end + 10;
            self.bytes(from, length)?;
            let value = match kind {
                1 => Ipv4Addr::from(self.array::<4>(from)?).to_string(),
                28 => Ipv6Addr::from(self.array::<16>(from)?).to_string(),
                2 | 5 | 12 => self.host(start, from)?.0,
                _ => record(kind),
            };
            let whole = format!("{host} {} {value}", record(kind));
            self.field("Answer", whole, at..from + length);
            found.push(value);
            // The answers of the local network come without a question.
            let sign = if asked.is_empty() { "" } else { " " };
            self.packet.info = format!("{asked}{sign}→ {}", found.join(", "));
            at = from + length;
        }
        Some(())
    }

    /// A name, and where what comes after it starts. It may go on somewhere before.
    fn host(&self, start: usize, mut at: usize) -> Option<(String, usize)> {
        let (mut host, mut end) = (String::new(), None);
        // More than any name has: it also ends the ones that go round in circles.
        for _ in 0..128 {
            match usize::from(self.u8(at)?) {
                0 => {
                    let host = if host.is_empty() { ".".into() } else { host };
                    return Some((host, end.unwrap_or(at + 1)));
                }
                length @ 1..64 => {
                    if !host.is_empty() {
                        host.push('.');
                    }
                    host.push_str(&clean(self.bytes(at + 1, length)?));
                    at += 1 + length;
                }
                0xc0.. => {
                    end = end.or(Some(at + 2));
                    at = start + usize::from(self.u16(at)? & 0x3fff);
                }
                _ => return None,
            }
        }
        None
    }

    pub(crate) fn tls(&mut self, start: usize) {
        self.layer("TLS", start..self.data.len());
        let mut parts: Vec<String> = Vec::new();
        let mut at = start;
        while let (Some(kind @ 20..=24), Some(length)) = (self.u8(at), self.u16(at + 3)) {
            let (body, length) = (at + 5, usize::from(length));
            let end = (body + length).min(self.data.len());
            let what = match kind {
                20 => "Change cipher",
                21 => "Alert",
                22 => match self.u8(body) {
                    Some(1) => "Client hello",
                    Some(2) => "Server hello",
                    Some(4) => "Session ticket",
                    Some(11) => "Certificate",
                    Some(12) => "Server key exchange",
                    Some(14) => "Server hello done",
                    Some(16) => "Client key exchange",
                    _ => "Encrypted handshake",
                },
                23 => "Application data",
                _ => "Heartbeat",
            };
            self.field("Record", what, at..end);
            let mut part = what.to_string();
            if let "Client hello" | "Server hello" = what
                && let Some(host) = self.hello(body, end, what == "Client hello")
            {
                part = format!("{part} {host}");
            }
            if parts.last() != Some(&part) {
                parts.push(part);
            }
            at = body + length;
        }
        self.packet.info = parts.join(", ");
    }

    /// The site it asks for, if it says so.
    fn hello(&mut self, start: usize, end: usize, client: bool) -> Option<String> {
        // Type, length, version and random number.
        let mut at = start + 4 + 2 + 32;
        at += 1 + usize::from(self.u8(at)?);
        if client {
            at += 2 + usize::from(self.u16(at)?);
            at += 1 + usize::from(self.u8(at)?);
        } else {
            let cipher = format!("0x{:04x}", self.u16(at)?);
            self.field("Cipher", cipher, at..at + 2);
            at += 3;
        }
        at += 2;
        let mut host = None;
        while at + 4 <= end {
            let (kind, length) = (self.u16(at)?, usize::from(self.u16(at + 2)?));
            let from = at + 4;
            let Some(body) = self.bytes(from, length) else {
                break; // the rest is in the next packet
            };
            let all = from..from + length;
            match (kind, body) {
                (0, [_, _, 0, _, _, name @ ..]) if client => {
                    host = Some(clean(name));
                    self.field("Server name", clean(name), all);
                }
                (16, [_, _, list @ ..]) => {
                    self.field("Application protocols", protocols(list), all);
                }
                (43, [_, list @ ..]) if client => {
                    let names = list.as_chunks().0.iter().filter_map(version);
                    let names: Vec<_> = names.collect();
                    self.field("Versions", names.join(", "), all);
                }
                (43, chosen) => {
                    let chosen = chosen.try_into().ok();
                    let name = chosen.as_ref().and_then(version);
                    self.field("Version", name.unwrap_or("—"), all);
                }
                _ => {}
            }
            at = from + length;
        }
        host
    }

    fn http(&mut self, name: &'static str, start: usize) {
        self.layer(name, start..self.data.len());
        let mut at = start;
        let mut host = None;
        let data = self.data;
        for line in data[start..].split_inclusive(|byte| *byte == b'\n') {
            let text = line.strip_suffix(b"\n").unwrap_or(line);
            let text = text.strip_suffix(b"\r").unwrap_or(text);
            if text.is_empty() || at - start > 16 * 1024 {
                break;
            }
            let all = at..at + text.len();
            let text = clean(text);
            if at == start {
                self.field("First line", &text, all);
                self.packet.info = text;
            } else {
                if let Some((name, value)) = text.split_once(':')
                    && name.eq_ignore_ascii_case("host")
                {
                    host = Some(value.trim().to_string());
                }
                self.field("Header", text, all);
            }
            at += line.len();
        }
        if let Some(host) = host.filter(|_| name == "HTTP") {
            self.packet.info = format!("{} {host}", self.packet.info);
        }
    }

    /// Without its keys, only what goes outside.
    /// shortcut: the site it asks for is encrypted with a public key, read it when there is AES.
    fn quic(&mut self, at: usize) -> Option<()> {
        self.layer("QUIC", at..self.data.len());
        self.packet.info = "Protected".into();
        let first = self.u8(at)?;
        if first & 0x80 == 0 {
            return Some(());
        }
        let version = self.u32(at + 1)?;
        let kind = match (version, first >> 4 & 3) {
            (0, _) => "Version negotiation",
            (_, 0) => "Initial",
            (_, 1) => "0-RTT",
            (_, 2) => "Handshake",
            _ => "Retry",
        };
        self.packet.info = kind.into();
        self.field("Type", kind, at..at + 1);
        self.field("Version", version, at + 1..at + 5);
        let mut from = at + 5;
        for name in ["Destination ID", "Source ID"] {
            let length = usize::from(self.u8(from)?);
            let id = self.bytes(from + 1, length)?;
            let id: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
            self.field(name, id, from + 1..from + 1 + length);
            from += 1 + length;
        }
        Some(())
    }

    fn dhcp(&mut self, start: usize) -> Option<()> {
        self.layer("DHCP", start..self.data.len());
        let offered = Ipv4Addr::from(self.array::<4>(start + 16)?);
        self.field("Address", offered, start + 16..start + 20);
        let mut at = start + 240;
        loop {
            let (kind, length) = match self.u8(at)? {
                0 => {
                    at += 1;
                    continue;
                }
                255 => return Some(()),
                kind => (kind, usize::from(self.u8(at + 1)?)),
            };
            let value = self.bytes(at + 2, length)?;
            let all = at..at + 2 + length;
            match (kind, value) {
                (53, [message]) => {
                    let names = [
                        "Discover", "Offer", "Request", "Decline", "Ack", "Nak", "Release",
                        "Inform",
                    ];
                    let message = usize::from(*message).checked_sub(1);
                    let name = message.and_then(|number| names.get(number)).unwrap_or(&"—");
                    self.field("Type", name, all);
                    self.packet.info = match offered.is_unspecified() {
                        true => (*name).into(),
                        false => format!("{name} {offered}"),
                    };
                }
                (12, name) => self.field("Host name", clean(name), all),
                _ => {}
            }
            at += 2 + length;
        }
    }
}

fn record(kind: u16) -> String {
    let name = match kind {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        47 => "NSEC",
        65 => "HTTPS",
        255 => "ANY",
        _ => return format!("TYPE{kind}"),
    };
    name.into()
}

fn version(number: &[u8; 2]) -> Option<&'static str> {
    Some(match number {
        [3, 1] => "TLS 1.0",
        [3, 2] => "TLS 1.1",
        [3, 3] => "TLS 1.2",
        [3, 4] => "TLS 1.3",
        _ => return None, // browsers also say made-up ones, on purpose
    })
}

/// Each one with its length before it.
fn protocols(mut list: &[u8]) -> String {
    let mut names = Vec::new();
    while let [length, rest @ ..] = list {
        let Some((name, rest)) = rest.split_at_checked(usize::from(*length)) else {
            break;
        };
        names.push(clean(name));
        list = rest;
    }
    names.join(", ")
}
