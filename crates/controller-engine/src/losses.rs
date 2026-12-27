//! What goes wrong in what is sent over TCP: what is repeated, what is missing and what is cut. In
//! doubt it says nothing: it would make whoever reads it blame the network.
//! shortcut: a packet split by IP is taken for a short one, join them if TCP is ever seen split.

use std::{collections::HashMap, mem::take, net::SocketAddr};

use controller_dissect::Segment;
use controller_protocol::Issue;

use crate::{packets::IDLE_US, talk::distance};

/// Farther than any side sends without an answer: it is another connection.
const FAR: i64 = 16 << 20;
/// How many gaps are remembered on each side. Those that never fill go when the other one answers.
const MOST: usize = 1000;

/// Each connection by its two ends, the lower one first.
#[derive(Default)]
pub struct Losses(HashMap<(SocketAddr, SocketAddr), Connection>);

#[derive(Default)]
struct Connection {
    last_us: u64,
    sides: [Side; 2],
}

/// What is known of what one side sends.
#[derive(Default)]
struct Side {
    /// From which number it has been seen, and the one of its next byte.
    seen: Option<(u32, u32)>,
    /// The number it asked for the connection with.
    opened: Option<u32>,
    /// From where to where, what has not been seen.
    gaps: Vec<(u32, u32)>,
    /// The other side has all before this.
    received: Option<u32>,
    /// It has no room for more.
    full: bool,
    /// It said goodbye, or cut.
    ended: bool,
    /// It did not want the connection.
    refused: bool,
}

impl Losses {
    /// `length` is how many bytes it says, although they were not all captured.
    pub fn of(
        &mut self,
        from: SocketAddr,
        to: SocketAddr,
        segment: Segment,
        length: u32,
        now_us: u64,
    ) -> Option<Issue> {
        let connection = self.0.entry(key(from, to)).or_default();
        if now_us.saturating_sub(connection.last_us) > IDLE_US {
            connection.sides = Default::default();
        }
        connection.last_us = connection.last_us.max(now_us);
        let [low, high] = &mut connection.sides;
        match from <= to {
            true => low.sends(high, segment, length),
            false => high.sends(low, segment, length),
        }
    }

    pub fn forget(&mut self, one: SocketAddr, other: SocketAddr) {
        self.0.remove(&key(one, other));
    }
}

impl Side {
    fn sends(&mut self, other: &mut Self, segment: Segment, length: u32) -> Option<Issue> {
        let start = segment.sequence;
        if segment.opens {
            return self.opens(other, segment, length);
        }
        if segment.cuts {
            let over = self.ended || other.ended;
            self.ended = true;
            self.refused = self.seen.is_none() && other.opened.is_some();
            return match self.refused {
                _ if over => None,
                true => Some(Issue::Refused),
                false => Some(Issue::Cut),
            };
        }
        if let Some(answered) = segment.answered {
            let known = other.received;
            if known.is_none_or(|known| distance(known, answered) > 0) {
                other.received = Some(answered);
            }
            // It does have them: they are not on their way.
            other.gaps.retain(|gap| distance(answered, gap.1) > 0);
        }
        self.full = segment.window == 0;
        self.ended |= segment.ends;
        let length = length + u32::from(segment.ends); // the goodbye takes a number
        if length == 0 {
            return None;
        }
        let end = start.wrapping_add(length);
        let Some((first, next)) = self.seen else {
            self.seen = Some((start, end));
            return None;
        };
        let (ahead, new) = (distance(next, start), distance(next, end));
        if ahead.abs() > FAR || new.abs() > FAR {
            *self = Self {
                seen: Some((start, end)),
                ..Self::default()
            };
            return None;
        }
        if new > 0 {
            // Not too far behind: the numbers go round.
            let old = distance(first, end) > 2 * FAR;
            let first = if old {
                end.wrapping_sub(FAR as u32)
            } else {
                first
            };
            self.seen = Some((first, end));
        }
        if ahead > 0 {
            if self.gaps.len() == MOST {
                self.gaps.remove(0);
            }
            self.gaps.push((next, start));
            return Some(Issue::Missing);
        }
        if ahead == 0 || distance(first, start) < 0 || self.fills(start, end) {
            return None;
        }
        // A byte that asks whether the other side is still there, or has room by now.
        let had = self
            .received
            .is_some_and(|received| distance(next, received) >= 0);
        let asks = ahead == -1 && !segment.ends && (new > 0 || had || other.full);
        (!asks).then_some(Issue::Repeated)
    }

    fn opens(&mut self, other: &mut Self, segment: Segment, length: u32) -> Option<Issue> {
        let start = segment.sequence;
        let asks = segment.answered.is_none();
        if self.opened != Some(start) {
            *self = Self {
                seen: Some((start, start.wrapping_add(1 + length))),
                opened: Some(start),
                ..Self::default()
            };
            if asks {
                *other = Self::default();
            }
            return None;
        }
        if asks && other.refused {
            // It insists: what comes next is the answer to this.
            *other = Self::default();
            return None;
        }
        match asks && other.seen.is_none() {
            true => Some(Issue::NoAnswer),
            false => Some(Issue::Repeated),
        }
    }

    /// Whether there is something in it that had not been seen.
    fn fills(&mut self, start: u32, end: u32) -> bool {
        let mut any = false;
        for (from, to) in take(&mut self.gaps) {
            let long = distance(from, to);
            let first = distance(from, start).max(0);
            let last = distance(from, end).min(long);
            if first >= last {
                self.gaps.push((from, to));
                continue;
            }
            any = true;
            if first > 0 {
                self.gaps.push((from, start));
            }
            if last < long {
                self.gaps.push((end, to));
            }
        }
        any
    }
}

fn key(one: SocketAddr, other: SocketAddr) -> (SocketAddr, SocketAddr) {
    (one.min(other), one.max(other))
}
