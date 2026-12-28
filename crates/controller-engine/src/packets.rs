//! The captured packets, in memory. No threads or clock: everything comes in as parameters.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    io::{self, BufWriter, Write},
    iter,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use controller_dissect::{Greeting, Packet, Ports, dissect};
use controller_protocol::{
    CaptureStatus, Column, ErrorCode, Event, Issue, Moment, PacketField, PacketLayer, PacketRow,
    ProcessKey, Proto, Query, Traffic, TrafficRow,
};
use pcap_file::{
    DataLink, PcapError,
    pcapng::{
        PcapNgWriter,
        blocks::{
            enhanced_packet::{EnhancedPacketBlock, EnhancedPacketOption},
            interface_description::InterfaceDescriptionBlock,
        },
    },
};

use crate::{
    disk::replace,
    losses::Losses,
    places::Atlas,
    replay::Saved,
    source::RawPacket,
    talk::Talk,
    view::{self, Cell, Search, Table},
};

/// More than this, and the list could not be scrolled precisely.
const MAX_PACKETS: usize = 300_000;
/// At 100 Mbit/s it is some 20 seconds. What makes room can go to disk, if it is asked for.
const MAX_BYTES: usize = 256 << 20;
/// In how many packets it is looked for what a QUIC connection says first.
const FIRST: usize = 16;
/// How many moments a capture is split into, at most.
const MOMENTS: u64 = 120;
/// How long each one can last, in milliseconds. Beyond that, twice as much each time.
const STEPS: [u64; 22] = [
    1, 2, 5, 10, 20, 50, 100, 200, 500, 1_000, 2_000, 5_000, 10_000, 15_000, 30_000, 60_000,
    120_000, 300_000, 600_000, 900_000, 1_800_000, 3_600_000,
];
/// What each one takes besides its data, roughly.
const OVERHEAD: usize = 300;
/// After such a silence, the same ports may belong to someone else.
pub const IDLE_US: u64 = 60_000_000;
/// How long the owner of new traffic is looked for.
const SEARCH_US: u64 = 5_000_000;

/// Local and remote.
pub type Ends = (Proto, SocketAddr, SocketAddr);

#[derive(Debug, Clone, PartialEq)]
pub struct Program {
    /// Without it, it comes from a file: by now its PID may belong to something else.
    pub key: Option<ProcessKey>,
    pub name: String,
    pub path: Option<String>,
    pub services: Vec<String>,
}

pub struct Packets {
    room: (usize, usize),
    kept: VecDeque<Kept>,
    bytes: usize,
    next_id: u64,
    first_us: Option<u64>,
    discarded: u64,
    flows: HashMap<u32, Flow>,
    /// The latest one between those ends.
    current: HashMap<Ends, u32>,
    next_flow: u32,
    /// Without a known program, for now.
    pending: Vec<u32>,
    unsaved: bool,
    losses: Losses,
    /// The capture itself has lost some.
    behind: bool,
    /// Those that made room for others, if somebody wants them.
    old: Option<Vec<Record>>,
}

/// What a file says of a packet, with what is known of its program by now.
pub struct Record {
    id: u64,
    ts_us: u64,
    link: u32,
    orig_len: u32,
    data: Arc<[u8]>,
    inbound: Option<bool>,
    comment: Option<String>,
}

struct Kept {
    id: u64,
    ts_us: u64,
    link: u32,
    orig_len: u32,
    data: Arc<[u8]>,
    flow: Option<u32>,
    inbound: Option<bool>,
    protocol: &'static str,
    source: Option<IpAddr>,
    destination: Option<IpAddr>,
    ports: Option<Ports>,
    info: String,
    issue: Option<Issue>,
    /// What can be searched, in lowercase.
    text: Box<str>,
}

struct Flow {
    ends: Ends,
    pid: Option<u32>,
    program: Option<Program>,
    /// What can be searched of its program, in lowercase.
    text: String,
    packets: u32,
    first_us: u64,
    last_us: u64,
    /// The first flow of its conversation: within this machine, each side has its own.
    talk: u32,
    /// Its local side is not the one that began it.
    turned: bool,
    /// So far it has only been asked for.
    opening: bool,
    /// The first one it was seen to speak, over TCP or UDP.
    protocol: &'static str,
    /// Until the site is known, if it is QUIC.
    greeting: Greeting,
}

/// What is added up together.
#[derive(PartialEq, Eq, Hash)]
enum Shared<'a> {
    Conversation(u32),
    Program(&'a str),
    Pid(u32),
    Protocol(&'static str),
    Unknown,
}

impl Default for Packets {
    fn default() -> Self {
        Self::with_room(MAX_PACKETS, MAX_BYTES)
    }
}

impl Packets {
    pub fn with_room(packets: usize, bytes: usize) -> Self {
        Self {
            room: (packets, bytes),
            kept: VecDeque::new(),
            bytes: 0,
            next_id: 1,
            first_us: None,
            discarded: 0,
            flows: HashMap::new(),
            current: HashMap::new(),
            next_flow: 0,
            pending: Vec::new(),
            unsaved: false,
            losses: Losses::default(),
            behind: false,
            old: None,
        }
    }

    pub fn room(&self) -> (usize, usize) {
        self.room
    }

    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    /// The numbers go on: a packet that was on screen is not taken for another. If somebody wants
    /// those that make room for others, these are for them too.
    pub fn clear(&mut self) {
        while self.old.is_some() && !self.is_empty() {
            self.discard();
        }
        *self = Self {
            next_id: self.next_id,
            next_flow: self.next_flow,
            old: self.old.take(),
            ..Self::with_room(self.room.0, self.room.1)
        };
    }

    /// Another capture begins, after what there was: what came in between was not lost.
    pub fn resume(&mut self) {
        (self.losses, self.behind) = (Losses::default(), false);
    }

    /// Whether those that make room for others are for `take_old`, or lost.
    pub fn keep_old(&mut self, keep: bool) {
        self.old = keep.then(Vec::new);
    }

    pub fn take_old(&mut self) -> Vec<Record> {
        self.old.as_mut().map(std::mem::take).unwrap_or_default()
    }

    /// All of them as they are now, to write them without anybody having to wait.
    pub fn all(&self) -> Vec<Record> {
        self.kept.iter().map(|kept| self.record(kept)).collect()
    }

    /// These are in a file. More may have come since.
    pub fn saved(&mut self, all: &[Record]) {
        let last = all.last().map(|packet| packet.id);
        self.unsaved &= self.kept.back().map(|kept| kept.id) > last;
    }

    /// From here on, what is missing may be because of the capture.
    pub fn fell_behind(&mut self) {
        self.behind = true;
    }

    /// `ours` are the addresses of this machine.
    pub fn add(&mut self, raw: RawPacket, link: u32, packet: Packet, ours: &HashSet<IpAddr>) {
        let inbound = packet.source.map(|source| !ours.contains(&source));
        self.keep(raw, link, packet, inbound);
        self.unsaved = true;
        while self.kept.len() > self.room.0 || self.bytes > self.room.1 {
            self.discard();
        }
    }

    /// From a file, which has more after it: when there is no room it is not kept, and it says so.
    pub fn restore(&mut self, saved: Saved, packet: Packet) -> bool {
        let bytes = self.bytes + saved.raw.data.len() + OVERHEAD;
        if self.kept.len() >= self.room.0 || bytes > self.room.1 {
            return false;
        }
        let flow = self.keep(saved.raw, saved.link, packet, saved.inbound);
        self.pending.clear(); // whose it was cannot be asked now
        if let Some(id) = flow
            && self.flows[&id].pid.is_none()
            && let Some((pid, name)) = saved.comment.as_deref().and_then(owner)
        {
            let program = name.map(|name| Program {
                key: None,
                name: name.into(),
                path: None,
                services: Vec::new(),
            });
            self.belongs(id, pid, program);
        }
        true
    }

    fn keep(
        &mut self,
        raw: RawPacket,
        link: u32,
        mut packet: Packet,
        inbound: Option<bool>,
    ) -> Option<u32> {
        let flow = self.flow(&packet, inbound, raw.ts_us);
        if !packet.greeting.is_empty()
            && let Some(flow) = flow.and_then(|id| self.flows.get_mut(&id))
        {
            flow.greeting.join(&packet.greeting);
            if flow.greeting.tell(&mut packet) {
                flow.greeting = Greeting::default();
            }
        }
        let issue = self.issue(&packet, &raw);
        self.first_us.get_or_insert(raw.ts_us);
        let mut kept = Kept {
            id: self.next_id,
            ts_us: raw.ts_us,
            link,
            orig_len: raw.orig_len,
            data: raw.data.into(),
            flow,
            inbound,
            protocol: packet.protocol,
            source: packet.source,
            destination: packet.destination,
            ports: packet.ports,
            info: packet.info,
            issue,
            text: Box::default(),
        };
        let ends = [kept.source(), kept.destination()].map(Option::unwrap_or_default);
        let text = [kept.protocol, &ends[0], &ends[1], &kept.info].join("\n");
        kept.text = text.to_lowercase().into();
        self.next_id += 1;
        self.bytes += kept.data.len() + OVERHEAD;
        self.kept.push_back(kept);
        flow
    }

    fn issue(&mut self, packet: &Packet, raw: &RawPacket) -> Option<Issue> {
        let (ports, segment) = (packet.ports?, packet.segment?);
        let from = SocketAddr::new(packet.source?, ports.source);
        let to = SocketAddr::new(packet.destination?, ports.destination);
        // What was not captured of it is at the end.
        let cut = raw.orig_len.saturating_sub(raw.data.len() as u32);
        let length = (packet.payload.len() as u32).saturating_add(cut);
        match self.losses.of(from, to, segment, length, raw.ts_us) {
            Some(Issue::Missing) if self.behind => Some(Issue::NotCaptured),
            issue => issue,
        }
    }

    fn flow(&mut self, packet: &Packet, inbound: Option<bool>, now_us: u64) -> Option<u32> {
        let ports = packet.ports?;
        let proto = if ports.tcp { Proto::Tcp } else { Proto::Udp };
        let from = SocketAddr::new(packet.source?, ports.source);
        let to = SocketAddr::new(packet.destination?, ports.destination);
        let (there, back) = ((proto, from, to), (proto, to, from));
        let turned = inbound.unwrap_or_else(|| {
            // It is not said: as before or, if it is new, who opens it or has the higher port.
            let known = |ends| self.current.contains_key(ends);
            let higher = ports.source >= ports.destination;
            !packet.opens && !known(&there) && (known(&back) || !higher)
        });
        let (ends, other) = if turned { (back, there) } else { (there, back) };
        let current = |ends| {
            let id = *self.current.get(ends)?;
            let flow = self.flows.get(&id)?;
            let quiet = now_us.saturating_sub(flow.last_us) > IDLE_US;
            // Asked for again without an answer, it is the same one.
            let same = !quiet && (!packet.opens || flow.opening);
            same.then_some(id)
        };
        let id = match current(&ends) {
            Some(id) => id,
            None => {
                let id = self.next_flow;
                self.next_flow = id.wrapping_add(1);
                let twin = current(&other).filter(|_| !packet.opens);
                let twin = twin.map(|twin| &self.flows[&twin]);
                let flow = Flow {
                    ends,
                    pid: None,
                    program: None,
                    text: String::new(),
                    packets: 0,
                    first_us: now_us,
                    last_us: now_us,
                    talk: twin.map_or(id, |twin| twin.talk),
                    turned: twin.is_some_and(|twin| !twin.turned),
                    opening: true,
                    protocol: packet.protocol,
                    greeting: Greeting::default(),
                };
                self.flows.insert(id, flow);
                self.current.insert(ends, id);
                self.pending.push(id);
                if packet.opens {
                    // What answered the previous one is not of this one.
                    self.current.remove(&other);
                }
                id
            }
        };
        let flow = self.flows.get_mut(&id)?;
        flow.packets += 1;
        flow.last_us = now_us;
        flow.opening &= packet.opens;
        if bare(flow.protocol) {
            flow.protocol = packet.protocol;
        }
        Some(id)
    }

    fn discard(&mut self) {
        let Some(old) = self.kept.pop_front() else {
            return;
        };
        self.discarded += 1;
        self.bytes -= old.data.len() + OVERHEAD;
        let flow = old.flow;
        let record = self.old.is_some().then(|| self.record(&old));
        if let Some(gone) = &mut self.old {
            gone.extend(record);
        }
        let Some((id, flow)) = flow.and_then(|id| Some((id, self.flows.get_mut(&id)?))) else {
            return;
        };
        flow.packets -= 1;
        if flow.packets == 0 {
            let ends = flow.ends;
            self.flows.remove(&id);
            if self.current.get(&ends) == Some(&id) {
                self.current.remove(&ends);
                self.losses.forget(ends.1, ends.2);
            }
        }
    }

    /// Whose program is not known, and its PID if that is.
    pub fn pending(&mut self) -> Vec<(u32, Ends, Option<u32>)> {
        let now_us = self.kept.back().map_or(0, |packet| packet.ts_us);
        let flows = &self.flows;
        self.pending.retain(|id| {
            let flow = flows.get(id);
            flow.is_some_and(|flow| {
                let fresh = now_us.saturating_sub(flow.first_us) <= SEARCH_US;
                flow.program.is_none() && fresh
            })
        });
        let known = |id: &u32| Some((*id, flows.get(id)?.ends, flows.get(id)?.pid));
        self.pending.iter().filter_map(known).collect()
    }

    pub fn belongs(&mut self, flow: u32, pid: u32, program: Option<Program>) {
        let Some(flow) = self.flows.get_mut(&flow) else {
            return;
        };
        let mut text = pid.to_string();
        if let Some(Program { name, services, .. }) = &program {
            text = format!("{text}\n{name}\n{}", services.join("\n")).to_lowercase();
        }
        (flow.pid, flow.program, flow.text) = (Some(pid), program, text);
    }

    /// What is known of it here. The rest is up to who listens.
    pub fn status(&self) -> CaptureStatus {
        CaptureStatus {
            packets: self.kept.len() as u32,
            discarded: self.discarded,
            unsaved: self.unsaved,
            ..CaptureStatus::default()
        }
    }

    /// Packets always go as they arrived: only what adds them up can be sorted.
    pub fn query(&self, query: &Query, atlas: &Atlas) -> Event {
        self.rows(query, atlas).unwrap_or_else(|refused| refused)
    }

    fn rows(&self, query: &Query, atlas: &Atlas) -> Result<Event, Event> {
        if let Some(by) = sums(query) {
            let (table, rows) = (TrafficTable(query.spanish), self.sums(query, by, atlas)?);
            let rows = view::select(&table, rows, &unfiltered(query))?;
            return Ok(Event::TrafficRows {
                total: rows.len() as u32,
                offset: query.offset,
                rows: view::page(&rows, query).to_vec(),
            });
        }
        let search = Search::new(&query.filter, PacketTable::COLUMNS)?;
        let marks = query.marks.iter();
        let marks = marks.map(|mark| Search::new(mark, PacketTable::COLUMNS));
        let marks = marks.collect::<Result<Vec<_>, _>>()?;
        let table = PacketTable(self, HashMap::new(), query.spanish);
        let row = |kept: &Kept| {
            let found = |mark: &Search| !mark.is_empty() && mark.fits(&table, &kept);
            PacketRow {
                mark: marks.iter().position(found).map(|mark| mark as u8),
                ..self.row(kept)
            }
        };
        let (from, limit) = (query.offset as usize, query.limit as usize);
        let limit = limit.min(view::MAX_PAGE);
        let (total, rows) = if search.is_empty() && query.traffic.is_none() {
            let shown = self.kept.iter().skip(from).take(limit);
            (self.kept.len(), shown.map(row).collect())
        } else {
            let (mut total, mut rows) = (0, Vec::new());
            for kept in self.matching(&search, query, HashMap::new()) {
                if total >= from && rows.len() < limit {
                    rows.push(row(kept));
                }
                total += 1;
            }
            (total, rows)
        };
        Ok(Event::PacketRows {
            total: total as u32,
            offset: query.offset,
            rows,
        })
    }

    fn matching(
        &self,
        search: &Search,
        query: &Query,
        places: HashMap<u32, Names>,
    ) -> impl Iterator<Item = &Kept> {
        let of = query.traffic;
        let table = PacketTable(self, places, query.spanish);
        self.kept.iter().filter(move |kept| {
            if let Some(Traffic::Conversation(id)) = of
                && self.whose(kept).is_none_or(|flow| flow.talk != id)
            {
                return false;
            }
            search.fits(&table, kept)
        })
    }

    pub fn csv(
        &self,
        query: &Query,
        separator: char,
        atlas: &Atlas,
    ) -> Result<(String, u32), Event> {
        if let Some(by) = sums(query) {
            let (table, rows) = (TrafficTable(query.spanish), self.sums(query, by, atlas)?);
            let rows = view::select(&table, rows, &unfiltered(query))?;
            let text = view::csv(&table, &rows, separator);
            return Ok((text, rows.len() as u32));
        }
        let search = Search::new(&query.filter, PacketTable::COLUMNS)?;
        let items: Vec<_> = self.matching(&search, query, HashMap::new()).collect();
        let table = PacketTable(self, HashMap::new(), query.spanish);
        let text = view::csv(&table, &items, separator);
        Ok((text, items.len() as u32))
    }

    fn whose(&self, kept: &Kept) -> Option<&Flow> {
        self.flows.get(&kept.flow?)
    }

    /// Whether it is said by the one that began the conversation.
    fn sent(kept: &Kept, flow: &Flow) -> bool {
        let port = kept.ports.map(|ports| ports.source);
        let from = kept.source.zip(port).map(SocketAddr::from);
        (from == Some(flow.ends.1)) != flow.turned
    }

    /// Of the packets the search finds, what each one adds up to.
    fn sums(&self, query: &Query, by: Traffic, atlas: &Atlas) -> Result<Vec<TrafficRow>, Event> {
        let mut rows: Vec<(TrafficRow, u64)> = Vec::new();
        let mut places = HashMap::new();
        // What it is about does not depend on what was searched for.
        let mut spoken = HashMap::new();
        for flow in self.flows.values().filter(|flow| !bare(flow.protocol)) {
            let known = spoken.entry(flow.talk).or_insert(flow.protocol);
            if !flow.turned {
                *known = flow.protocol;
            }
        }
        let columns = match by {
            Traffic::Conversations => TrafficTable::COLUMNS,
            _ => PacketTable::COLUMNS,
        };
        let search = Search::new(&query.filter, columns)?;
        let mut placed: HashMap<_, Names> = HashMap::new();
        if by == Traffic::Conversations && !search.is_empty() {
            for flow in self.flows.values() {
                let place = atlas.of(flow.sides().1.ip());
                let names = placed.entry(flow.talk).or_default();
                for column in [Column::Country, Column::Owner, Column::Listed] {
                    if let Some(Cell::Text(name)) =
                        view::place(place.as_ref(), column, query.spanish)
                    {
                        names.push((column, name.to_lowercase()));
                    }
                }
            }
        }
        for kept in self.matching(&search, query, placed) {
            let flow = self.whose(kept);
            let named = flow.and_then(|flow| flow.program.as_ref());
            let pid = flow.and_then(|flow| flow.pid);
            let spoken = flow.and_then(|flow| spoken.get(&flow.talk));
            let protocol = spoken.copied().unwrap_or(kept.protocol);
            let shared = match (by, flow) {
                (Traffic::Protocols, _) => Shared::Protocol(protocol),
                (Traffic::Applications, _) => match (named, pid) {
                    (Some(program), _) => Shared::Program(&program.name),
                    (None, Some(pid)) => Shared::Pid(pid),
                    (None, None) => Shared::Unknown,
                },
                (_, Some(flow)) => Shared::Conversation(flow.talk),
                // Without ports there is no conversation.
                (_, None) => continue,
            };
            let at = self.at_us(kept);
            let place = *places.entry(shared).or_insert_with(|| {
                rows.push((self.sum(protocol, flow, by, atlas), at));
                rows.len() - 1
            });
            let (row, first) = &mut rows[place];
            row.packets += 1;
            let bytes = u64::from(kept.orig_len);
            row.bytes += bytes;
            row.losses += u32::from(kept.lost());
            let sent = match (by, flow) {
                (Traffic::Conversations, Some(flow)) => Some(Self::sent(kept, flow)),
                _ => self.outgoing(kept),
            };
            match sent {
                Some(true) => row.up_bytes += bytes,
                Some(false) => row.down_bytes += bytes,
                None => {}
            }
            // They may come slightly out of order.
            let last = (*first + row.duration_us).max(at);
            *first = at.min(*first);
            row.duration_us = last - *first;
        }
        Ok(rows.into_iter().map(|(row, _)| row).collect())
    }

    /// shortcut: within this machine all of it is sent, by whoever sends it; count it for the one
    /// that receives it too if that is missed.
    fn outgoing(&self, kept: &Kept) -> Option<bool> {
        let said = kept.inbound.map(|inbound| !inbound);
        said.or_else(|| Some(Self::sent(kept, self.whose(kept)?)))
    }

    /// Of the packets that the same query would list, how they were spread over time.
    pub fn timeline(&self, query: &Query) -> Event {
        let search = match Search::new(&query.filter, PacketTable::COLUMNS) {
            Ok(search) => search,
            Err(refused) => return refused,
        };
        let kept: Vec<_> = self.matching(&search, query, HashMap::new()).collect();
        let times = || kept.iter().map(|kept| self.at_us(kept));
        let (first, last) = (times().min().unwrap_or(0), times().max().unwrap_or(0));
        let longer = iter::successors(Some(7_200_000), |step: &u64| step.checked_mul(2));
        let step_us = STEPS
            .into_iter()
            .chain(longer)
            .filter_map(|step| step.checked_mul(1_000))
            .find(|step| last / step - first / step < MOMENTS)
            .unwrap_or(u64::MAX);
        let start = first / step_us;
        let mut moments = vec![Moment::default(); (last / step_us - start + 1) as usize];
        for (row, kept) in kept.iter().enumerate() {
            let moment = &mut moments[(self.at_us(kept) / step_us - start) as usize];
            if moment.packets == 0 {
                moment.row = row as u32;
            }
            moment.packets += 1;
            moment.losses += u32::from(kept.lost());
            let bytes = u64::from(kept.orig_len);
            moment.bytes += bytes;
            match self.outgoing(kept) {
                Some(true) => moment.up_bytes += bytes,
                Some(false) => moment.down_bytes += bytes,
                None => {}
            }
        }
        if kept.is_empty() {
            moments.clear();
        }
        Event::Timeline {
            start_us: start * step_us,
            step_us,
            moments,
        }
    }

    /// Of the packets that the query would list, the next one that `mark` finds.
    pub fn next(&self, query: &Query, mark: &str, after: Option<u64>) -> Event {
        let search = |filter| Search::new(filter, PacketTable::COLUMNS);
        let (search, mark) = match (search(&query.filter), search(mark)) {
            (Ok(search), Ok(mark)) => (search, mark),
            (Err(refused), _) | (_, Err(refused)) => return refused,
        };
        let table = PacketTable(self, HashMap::new(), query.spanish);
        let mut first = None;
        for (row, kept) in (0..).zip(self.matching(&search, query, HashMap::new())) {
            if mark.is_empty() || !mark.fits(&table, &kept) {
                continue;
            }
            first = first.or(Some(row));
            if after.is_none_or(|after| kept.id > after) {
                return Event::Next { row: Some(row) };
            }
        }
        Event::Next { row: first }
    }

    /// Still with nothing in it.
    fn sum(&self, protocol: &str, flow: Option<&Flow>, by: Traffic, atlas: &Atlas) -> TrafficRow {
        let talk = flow.filter(|_| by == Traffic::Conversations);
        // Of the one that began.
        let owner = flow.filter(|flow| match by {
            Traffic::Protocols => false,
            Traffic::Applications => true,
            _ => !flow.turned,
        });
        let program = owner.and_then(|flow| flow.program.as_ref());
        let ends = talk.map(Flow::sides);
        // A program may be many processes.
        let alone = talk.is_some() || program.is_none();
        TrafficRow {
            conversation: talk.map(|flow| flow.talk),
            pid: owner.and_then(|flow| flow.pid).filter(|_| alone),
            process_name: program.map(|program| program.name.clone()),
            path: program.and_then(|program| program.path.clone()),
            services: match (talk, program) {
                (Some(_), Some(program)) => program.services.clone(),
                _ => Vec::new(),
            },
            local: ends.map(|(local, _)| local.to_string()),
            remote: ends.map(|(_, remote)| remote.to_string()),
            place: ends.and_then(|(_, remote)| atlas.of(remote.ip())),
            protocol: match by {
                Traffic::Applications => String::new(),
                _ => protocol.into(),
            },
            packets: 0,
            losses: 0,
            down_bytes: 0,
            up_bytes: 0,
            bytes: 0,
            duration_us: 0,
        }
    }

    pub fn conversation(&self, id: u32) -> Event {
        let (mut talk, mut any) = (Talk::default(), false);
        for kept in &self.kept {
            let Some(flow) = self.whose(kept).filter(|flow| flow.talk == id) else {
                continue;
            };
            any = true;
            let packet = dissect(kept.link, &kept.data);
            if !talk.add(Self::sent(kept, flow), &packet, &kept.data) {
                break;
            }
        }
        match any {
            true => talk.end(),
            false => Event::Error {
                code: ErrorCode::NotFound,
                message: "the conversation is no longer kept".into(),
            },
        }
    }

    fn row(&self, kept: &Kept) -> PacketRow {
        let flow = self.whose(kept);
        let program = flow.and_then(|flow| flow.program.as_ref());
        PacketRow {
            id: kept.id,
            at_us: self.at_us(kept),
            process: program.and_then(|program| program.key),
            pid: flow.and_then(|flow| flow.pid),
            process_name: program.map(|program| program.name.clone()),
            path: program.and_then(|program| program.path.clone()),
            services: program.map_or(vec![], |program| program.services.clone()),
            inbound: kept.inbound,
            protocol: kept.protocol.into(),
            source: kept.source(),
            destination: kept.destination(),
            bytes: kept.orig_len,
            info: kept.info.clone(),
            conversation: flow.map(|flow| flow.talk),
            issue: kept.issue,
            mark: None,
        }
    }

    /// They may come slightly out of order.
    fn at_us(&self, kept: &Kept) -> u64 {
        kept.ts_us.saturating_sub(self.first_us.unwrap_or(0))
    }

    pub fn packet(&self, id: u64) -> Event {
        let first = self.kept.front().map_or(0, |kept| kept.id);
        let at = id.checked_sub(first).map(|at| at as usize);
        let Some(kept) = at.and_then(|at| self.kept.get(at)) else {
            return Event::Error {
                code: ErrorCode::NotFound,
                message: "the packet is no longer kept".into(),
            };
        };
        let mut packet = dissect(kept.link, &kept.data);
        if !packet.greeting.is_empty() {
            // The rest of it is in others of the first ones.
            let same = |other: &&Kept| other.flow == kept.flow && other.info.starts_with("Initial");
            for other in self.kept.iter().filter(same).take(FIRST) {
                let other = dissect(other.link, &other.data);
                packet.greeting.join(&other.greeting);
            }
            packet.greeting.clone().tell(&mut packet);
        }
        let layers = packet.layers.into_iter();
        Event::Packet {
            id,
            data: kept.data.to_vec(),
            layers: layers
                .map(|layer| PacketLayer {
                    name: layer.name.into(),
                    start: layer.at.start as u32,
                    end: layer.at.end as u32,
                    fields: layer
                        .fields
                        .into_iter()
                        .map(|field| PacketField {
                            name: field.name.into(),
                            value: field.value,
                            start: field.at.start as u32,
                            end: field.at.end as u32,
                        })
                        .collect(),
                })
                .collect(),
        }
    }

    fn record(&self, kept: &Kept) -> Record {
        Record {
            id: kept.id,
            ts_us: kept.ts_us,
            link: kept.link,
            orig_len: kept.orig_len,
            data: kept.data.clone(),
            inbound: kept.inbound,
            comment: self.comment(kept),
        }
    }

    /// Whose it is, as `owner` reads it.
    fn comment(&self, kept: &Kept) -> Option<String> {
        let flow = self.whose(kept)?;
        let pid = flow.pid?;
        Some(match &flow.program {
            Some(program) => format!("{} ({pid})", program.name),
            None => format!("PID {pid}"),
        })
    }
}

/// In pcapng, with the direction of each packet, and its program in the comment.
pub fn save(path: &Path, all: &[Record]) -> io::Result<()> {
    replace(path, |file| {
        let mut writer = Writer::new(BufWriter::new(file))?;
        all.iter().try_for_each(|packet| writer.add(packet))?;
        writer.flush()
    })
}

/// A file in pcapng.
pub struct Writer<W: Write> {
    inner: PcapNgWriter<W>,
    /// The kinds of link that it already has.
    links: Vec<u32>,
}

impl<W: Write> Writer<W> {
    pub fn new(file: W) -> io::Result<Self> {
        Ok(Self {
            inner: PcapNgWriter::new(file).map_err(failed)?,
            links: Vec::new(),
        })
    }

    pub fn add(&mut self, packet: &Record) -> io::Result<()> {
        let known = self.links.iter().position(|link| *link == packet.link);
        let interface = known.unwrap_or(self.links.len());
        if known.is_none() {
            self.links.push(packet.link);
            let block = InterfaceDescriptionBlock::new(DataLink::from(packet.link), 0);
            self.inner.write_pcapng_block(block).map_err(failed)?;
        }
        let block = EnhancedPacketBlock {
            interface_id: interface as u32,
            // pcap-file 2 writes the nanoseconds as if they were the file's microseconds.
            timestamp: Duration::from_nanos(packet.ts_us),
            original_len: packet.orig_len,
            data: (&*packet.data).into(),
            options: packet
                .comment
                .as_deref()
                .map(|comment| EnhancedPacketOption::Comment(comment.into()))
                .into_iter()
                .chain(
                    packet
                        .inbound
                        .map(|inbound| EnhancedPacketOption::Flags(if inbound { 1 } else { 2 })),
                )
                .collect(),
        };
        self.inner.write_pcapng_block(block).map_err(failed)?;
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.inner.get_mut().flush()
    }
}

fn failed(error: PcapError) -> io::Error {
    match error {
        PcapError::IoError(error) => error,
        error => io::Error::other(error),
    }
}

impl Record {
    /// What it takes in memory.
    pub fn bytes(&self) -> usize {
        self.data.len() + OVERHEAD
    }
}

impl Flow {
    /// The end that began, and the other one.
    fn sides(&self) -> (SocketAddr, SocketAddr) {
        match self.turned {
            true => (self.ends.2, self.ends.1),
            false => (self.ends.1, self.ends.2),
        }
    }
}

impl Kept {
    /// It was sent again, or something before it is missing.
    fn lost(&self) -> bool {
        matches!(self.issue, Some(Issue::Repeated | Issue::Missing))
    }

    fn source(&self) -> Option<String> {
        end(self.source, self.ports.map(|ports| ports.source))
    }

    fn destination(&self) -> Option<String> {
        end(self.destination, self.ports.map(|ports| ports.destination))
    }
}

fn end(address: Option<IpAddr>, port: Option<u16>) -> Option<String> {
    let address = address?;
    Some(match port {
        Some(port) => SocketAddr::new(address, port).to_string(),
        None => address.to_string(),
    })
}

/// What `save` writes in the comment. Anyone can write there: what does not look like it is not taken.
fn owner(comment: &str) -> Option<(u32, Option<&str>)> {
    if let Some(pid) = comment.strip_prefix("PID ") {
        return Some((pid.parse().ok()?, None));
    }
    let (name, pid) = comment.strip_suffix(')')?.rsplit_once(" (")?;
    let program = name == "System" || name.to_lowercase().ends_with(".exe");
    let sane = name.len() < 260 && !name.contains(char::is_control);
    (program && sane).then_some((pid.parse().ok()?, Some(name)))
}

/// Only what carries it, and not what is said.
fn bare(protocol: &str) -> bool {
    matches!(protocol, "TCP" | "UDP")
}

fn sums(query: &Query) -> Option<Traffic> {
    let one = |by: &Traffic| matches!(by, Traffic::Conversation(_));
    query.traffic.filter(|by| !one(by))
}

/// The search is done packet by packet, before adding them up.
fn unfiltered(query: &Query) -> Query {
    Query {
        filter: String::new(),
        ..query.clone()
    }
}

/// Whether the countries go in Spanish.
struct TrafficTable(bool);

impl Table for TrafficTable {
    type Item = TrafficRow;
    const COLUMNS: &'static [Column] = &[
        Column::Name,
        Column::Pid,
        Column::Local,
        Column::Remote,
        Column::Country,
        Column::Owner,
        Column::Listed,
        Column::Proto,
        Column::Packets,
        Column::Losses,
        Column::DownBytes,
        Column::UpBytes,
        Column::Total,
        Column::Duration,
    ];

    fn cell(&self, row: &TrafficRow, column: Column) -> Option<Cell> {
        let end = |end: &Option<String>| Some(Cell::Address(end.as_ref()?.parse().ok()?));
        Some(match column {
            Column::Name => Cell::text(row.process_name.as_ref()?),
            Column::Pid => Cell::Number(row.pid?.into()),
            Column::Local => end(&row.local)?,
            Column::Remote => end(&row.remote)?,
            Column::Country | Column::Owner | Column::Listed => {
                view::place(row.place.as_ref(), column, self.0)?
            }
            Column::Proto => Cell::text(Some(&*row.protocol).filter(|name| !name.is_empty())?),
            Column::Packets => Cell::Number(row.packets.into()),
            Column::Losses => Cell::Number(row.losses.into()),
            Column::DownBytes => Cell::Number(row.down_bytes),
            Column::UpBytes => Cell::Number(row.up_bytes),
            Column::Total => Cell::Number(row.bytes),
            Column::Duration => Cell::Number(row.duration_us),
            _ => return None,
        })
    }

    fn haystack(&self, _: &TrafficRow) -> String {
        String::new()
    }

    fn tie(&self, row: &TrafficRow) -> u64 {
        row.conversation.unwrap_or(0).into()
    }
}

/// Of a conversation, in lowercase: its countries and their owners.
type Names = Vec<(Column, String)>;

/// The names are only to search for them. At the end, whether the issues go in Spanish.
struct PacketTable<'a>(&'a Packets, HashMap<u32, Names>, bool);

impl<'a> Table for PacketTable<'a> {
    type Item = &'a Kept;
    const COLUMNS: &'static [Column] = &[
        Column::Time,
        Column::Name,
        Column::Pid,
        Column::Direction,
        Column::Source,
        Column::Destination,
        Column::Proto,
        Column::Bytes,
        Column::Info,
        Column::Issue,
    ];

    fn cell(&self, kept: &Self::Item, column: Column) -> Option<Cell> {
        let flow = self.0.whose(kept);
        let end = |ip: Option<IpAddr>, port: Option<u16>| {
            Some(match port {
                Some(port) => Cell::Address(SocketAddr::new(ip?, port)),
                None => Cell::Text(ip?.to_string()),
            })
        };
        Some(match column {
            Column::Time => {
                let at = self.0.at_us(kept);
                Cell::Text(format!("{}.{:06}", at / 1_000_000, at % 1_000_000))
            }
            Column::Name => Cell::text(&flow?.program.as_ref()?.name),
            Column::Pid => Cell::Number(flow?.pid?.into()),
            Column::Direction => Cell::text(if kept.inbound? { "in" } else { "out" }),
            Column::Source => end(kept.source, kept.ports.map(|ports| ports.source))?,
            Column::Destination => {
                end(kept.destination, kept.ports.map(|ports| ports.destination))?
            }
            Column::Country | Column::Owner | Column::Listed => {
                let mut names = self.1.get(&flow?.talk)?.iter();
                Cell::text(&names.find(|(of, _)| *of == column)?.1)
            }
            Column::Proto => Cell::text(kept.protocol),
            Column::Bytes => Cell::Number(kept.orig_len.into()),
            Column::Info => Cell::text(&kept.info),
            Column::Issue => Cell::text(kept.issue?.name(self.2)),
            _ => return None,
        })
    }

    fn haystack(&self, kept: &Self::Item) -> String {
        kept.text.to_string()
    }

    /// Without copying anything: there may be a great many.
    fn says(&self, kept: &Self::Item, word: &str) -> bool {
        kept.text.contains(word)
            || self.0.whose(kept).is_some_and(|flow| {
                let mut names = self.1.get(&flow.talk).into_iter().flatten();
                flow.text.contains(word) || names.any(|(_, name)| name.contains(word))
            })
    }

    fn tie(&self, kept: &Self::Item) -> u64 {
        kept.id
    }
}
