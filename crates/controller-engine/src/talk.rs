//! What two ends say to each other, put back together from their packets.

use std::collections::BTreeMap;

use controller_dissect::{Greeting, Packet, Segment, site};
use controller_protocol::{Event, Sealed, TalkPart};

/// shortcut: enough to read, not to take a file out of it; save the whole when that is asked for.
const MOST: usize = 1 << 20;

#[derive(Default)]
pub struct Talk<'a> {
    parts: Vec<TalkPart>,
    bytes: usize,
    /// The one that did not begin, and the one that did.
    sides: [Side<'a>; 2],
    /// From which part, and with what.
    sealed: Option<(usize, &'static str)>,
    /// Of QUIC.
    greeting: Greeting,
    more: bool,
}

/// What one side sends by TCP.
#[derive(Default)]
struct Side<'a> {
    /// The number of the next byte, and how many have gone before it.
    next: Option<u32>,
    at: i64,
    /// What came before its turn, by where it goes.
    waiting: BTreeMap<i64, &'a [u8]>,
}

impl<'a> Talk<'a> {
    /// In the order they were captured. Whether there is room for more.
    pub fn add(&mut self, sent: bool, packet: &Packet, data: &'a [u8]) -> bool {
        if self.sealed.is_none() && matches!(packet.protocol, "TLS" | "QUIC") {
            self.sealed = Some((self.parts.len(), packet.protocol));
        }
        self.greeting.join(&packet.greeting);
        let payload = data.get(packet.payload.clone()).unwrap_or_default();
        match packet.segment {
            Some(segment) => self.segment(sent, segment, payload),
            None if payload.is_empty() => {}
            None => self.say(sent, 0, payload, false),
        }
        !self.more
    }

    fn segment(&mut self, sent: bool, segment: Segment, data: &'a [u8]) {
        if let Some(answered) = segment.answered {
            // The other side did receive all of this: what is missing will not come.
            let side = &self.sides[usize::from(!sent)];
            if let Some(next) = side.next {
                self.deliver(!sent, side.at + distance(next, answered));
            }
        }
        let side = &mut self.sides[usize::from(sent)];
        let mut start = segment.sequence;
        if segment.opens {
            start = start.wrapping_add(1); // the opening takes a number
            if side.at == 0 {
                side.next = Some(start);
            }
        }
        if data.is_empty() {
            return;
        }
        let at = side.at + distance(*side.next.get_or_insert(start), start);
        let held = side.waiting.entry(at).or_insert(data);
        if held.len() < data.len() {
            *held = data;
        }
        self.deliver(sent, i64::MIN);
    }

    /// Says what is next, and what comes before `known` even if something is missing.
    fn deliver(&mut self, sent: bool, known: i64) {
        loop {
            let side = &mut self.sides[usize::from(sent)];
            let Some((&at, &data)) = side.waiting.first_key_value() else {
                return;
            };
            if at > side.at && at >= known {
                return;
            }
            side.waiting.pop_first();
            let missing = (at - side.at).max(0);
            // Sent again, all of it or its beginning.
            let old = (side.at - at).max(0) as usize;
            let Some(fresh) = data.get(old..).filter(|fresh| !fresh.is_empty()) else {
                continue;
            };
            let gone = missing + fresh.len() as i64;
            side.at += gone;
            side.next = side.next.map(|next| next.wrapping_add(gone as u32));
            self.say(sent, missing as u64, fresh, true);
        }
    }

    fn say(&mut self, sent: bool, missing: u64, data: &[u8], joined: bool) {
        let room = MOST - self.bytes;
        self.more |= data.len() > room;
        let data = &data[..data.len().min(room)];
        if data.is_empty() {
            return;
        }
        self.bytes += data.len();
        let here = self.parts.len();
        let begins = self.sealed.is_some_and(|(from, _)| from == here);
        match self.parts.last_mut() {
            Some(last) if joined && !begins && last.sent == sent && missing == 0 => {
                last.data.extend(data);
            }
            _ => self.parts.push(TalkPart {
                sent,
                missing,
                data: data.to_vec(),
            }),
        }
    }

    pub fn end(mut self) -> Event {
        for sent in [true, false] {
            self.deliver(sent, i64::MAX);
        }
        let sealed = self.sealed.map(|(from, protocol)| {
            let mut first = self.parts.iter().skip(from).take(2);
            Sealed {
                from: from as u32,
                protocol: protocol.into(),
                host: first
                    .find_map(|part| site(&part.data))
                    .or_else(|| self.greeting.site()),
            }
        });
        Event::Conversation {
            parts: self.parts,
            sealed,
            more: self.more,
        }
    }
}

/// The numbers go round.
pub fn distance(from: u32, to: u32) -> i64 {
    i64::from(to.wrapping_sub(from) as i32)
}
