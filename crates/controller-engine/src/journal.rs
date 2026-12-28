//! The history: which program connected to where, how much and when, hour by hour.

use std::{
    collections::{BTreeMap, HashMap},
    io,
};

use controller_protocol::{By, Column, Country, Event, HistoryRow, Land, Past, Proto, Query, date};
use serde::{Deserialize, Serialize};

use crate::{
    alerts::Alerts,
    view::{self, Cell, Search, Table},
};

/// How many days are kept, with today: a year of whole weeks.
pub const KEPT: u32 = 364;
/// With the clock years ahead everything looks old: it is believed after this many days of use.
pub const SURE: usize = 7;

/// Those that no longer have to be kept.
pub fn expired(days: impl Iterator<Item = u32>, kept: u32, today: u32) -> Vec<u32> {
    let (old, recent): (Vec<_>, Vec<_>) = days
        .filter(|day| *day <= today)
        .partition(|day| day + kept <= today);
    if recent.len() < SURE { Vec::new() } else { old }
}
/// Of one day. Past it, the new ones are added up together: an ordinary day has a few thousand.
const MAX_ROWS: usize = 20_000;

/// The two letters of a country.
pub type Code = [u8; 2];
/// In the place of those of a country, for what is in the network of this machine.
pub const LOCAL: Code = *b"--";

pub fn code(text: &str) -> Option<Code> {
    text.as_bytes().try_into().ok()
}

/// Who, and where to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Route {
    /// Empty: not known.
    pub name: String,
    /// The domain or, without it, the address. Empty: those past `MAX_ROWS`.
    pub host: String,
    pub port: u16,
    /// The port is this machine's.
    pub inbound: bool,
    pub proto: Proto,
    /// Where the other end was then. `None`: it is not known.
    pub country: Option<Code>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Sum {
    pub down: u64,
    pub up: u64,
    pub connections: u32,
}

impl Sum {
    fn add(&mut self, other: Self) {
        self.down += other.down;
        self.up += other.up;
        self.connections = self.connections.saturating_add(other.connections);
    }
}

/// Without a country it is as before 0.2.36, and that version can still read it.
#[derive(Clone, Serialize, Deserialize)]
struct Saved(
    u8,
    String,
    String,
    u16,
    bool,
    Proto,
    u64,
    u64,
    u32,
    #[serde(default, skip_serializing_if = "Option::is_none")] Option<String>,
);

/// What happened in a day, by hour.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "Vec<Saved>", into = "Vec<Saved>")]
pub struct Day(BTreeMap<(u8, Route), Sum>);

impl From<Vec<Saved>> for Day {
    fn from(rows: Vec<Saved>) -> Self {
        let mut day = Self::default();
        for Saved(hour, name, host, port, inbound, proto, down, up, connections, land) in rows {
            let route = Route {
                name,
                host,
                port,
                inbound,
                proto,
                country: land.and_then(|land| code(&land)),
            };
            let sum = Sum {
                down,
                up,
                connections,
            };
            day.add(hour, route, sum);
        }
        day
    }
}

impl From<Day> for Vec<Saved> {
    fn from(day: Day) -> Self {
        let row = |((hour, to), sum): ((u8, Route), Sum)| {
            let (down, up) = (sum.down, sum.up);
            let (port, inbound, proto) = (to.port, to.inbound, to.proto);
            let (name, host, count) = (to.name, to.host, sum.connections);
            let land = to.country.map(|code| String::from_utf8_lossy(&code).into());
            Saved(
                hour, name, host, port, inbound, proto, down, up, count, land,
            )
        };
        day.0.into_iter().map(row).collect()
    }
}

impl Day {
    pub fn add(&mut self, hour: u8, mut route: Route, sum: Sum) {
        if self.0.len() >= MAX_ROWS && !self.0.contains_key(&(hour, route.clone())) {
            (route.host, route.port, route.inbound) = (String::new(), 0, false);
        }
        self.0.entry((hour, route)).or_default().add(sum);
    }
}

/// Where it is kept, a file for each day.
pub trait Archive: Send + Sync {
    /// Also those that are damaged.
    fn days(&self) -> io::Result<Vec<u32>>;
    /// With nothing saved, empty.
    fn load(&self, day: u32) -> io::Result<Day>;
    fn save(&self, day: u32, rows: &Day) -> io::Result<()>;
    fn remove(&self, day: u32) -> io::Result<()>;
    /// Every day, and what is damaged. The alerts stay.
    fn clear(&self) -> io::Result<()>;
    /// With nothing saved, empty. `InvalidData`: it was damaged and is no longer there.
    fn load_alerts(&self) -> io::Result<Alerts>;
    fn save_alerts(&self, alerts: &Alerts) -> io::Result<()>;
}

#[derive(Default)]
struct Held {
    rows: Day,
    /// It has what the disk had.
    read: bool,
    /// The disk has it.
    saved: bool,
}

/// What is not yet safe on disk, and all of today.
#[derive(Default)]
pub struct Journal {
    days: BTreeMap<u32, Held>,
    /// How many times it has been deleted.
    clears: u32,
}

impl Journal {
    pub fn add(&mut self, day: u32, hour: u8, route: Route, sum: Sum) {
        let held = self.days.entry(day).or_default();
        held.rows.add(hour, route, sum);
        held.saved = false;
    }

    /// The days with something the disk does not have, and whether what the disk had is in them.
    pub fn pending(&self) -> Vec<(u32, bool)> {
        let days = self.days.iter().filter(|(_, held)| !held.saved);
        days.map(|(day, held)| (*day, held.read)).collect()
    }

    /// What the disk had of that day, together with what has happened since.
    pub fn merge(&mut self, day: u32, found: Day) {
        let held = self.days.entry(day).or_default();
        for ((hour, route), sum) in found.0 {
            held.rows.add(hour, route, sum);
        }
        held.read = true;
    }

    pub fn rows(&self, day: u32) -> Day {
        let held = self.days.get(&day);
        held.map(|held| held.rows.clone()).unwrap_or_default()
    }

    /// The disk has this. Of the days before, it is no longer needed here.
    pub fn saved(&mut self, day: u32, rows: &Day, today: u32) {
        if let Some(held) = self.days.get_mut(&day) {
            held.saved = held.rows == *rows;
        }
        self.days.retain(|&day, held| day >= today || !held.saved);
    }

    pub fn clear(&mut self) {
        self.days.clear();
        self.clears += 1;
    }
}

/// What a stretch covers, and where in it each hour goes.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Span {
    first: u32,
    days: u32,
}

impl Span {
    fn new(past: Past, today: u32) -> Self {
        let days = past.days.clamp(1, KEPT);
        let last = today.saturating_sub(past.back);
        Self {
            first: (last + 1).saturating_sub(days),
            days,
        }
    }

    fn covers(self) -> std::ops::Range<u32> {
        self.first..self.first + self.days
    }

    fn bars(self) -> usize {
        match self.days {
            1 => 24,
            2..=31 => self.days as usize,
            _ => self.days.div_ceil(7) as usize,
        }
    }

    fn bar(self, day: u32, hour: u8) -> usize {
        let day = day - self.first;
        let bar = match self.days {
            1 => usize::from(hour),
            2..=31 => day as usize,
            _ => (day / 7) as usize,
        };
        bar.min(self.bars() - 1) // whatever the file says
    }
}

/// Which days are to be read from the disk. When it changes, what was read no longer holds.
#[derive(Debug, Clone, PartialEq)]
pub struct Want {
    span: Span,
    days: Vec<u32>,
    clears: u32,
}

/// Everything there was in those days between a program and a place.
struct Entry {
    sum: Sum,
    last: (u32, u8),
    bars: Vec<(usize, (u64, u64))>,
}

/// What was read from the disk, already added up: a year does not fit any other way.
#[derive(Default)]
pub struct Shelf(HashMap<Route, Entry>);

impl Shelf {
    pub fn read(archive: &dyn Archive, want: &Want) -> Self {
        let mut shelf = Self::default();
        for &day in &want.days {
            // The one that cannot be read is set apart when it is.
            let rows = archive.load(day).unwrap_or_default();
            for ((hour, route), sum) in rows.0 {
                let entry = shelf.0.entry(route).or_insert(Entry {
                    sum: Sum::default(),
                    last: (day, hour),
                    bars: Vec::new(),
                });
                entry.sum.add(sum);
                entry.last = (day, hour); // they come in order
                let bar = want.span.bar(day, hour);
                match entry.bars.last_mut() {
                    Some((last, both)) if *last == bar => {
                        (both.0, both.1) = (both.0 + sum.down, both.1 + sum.up);
                    }
                    _ => entry.bars.push((bar, (sum.down, sum.up))),
                }
            }
        }
        shelf
    }
}

/// What a query finds: its rows, in order, and the bars.
pub struct Found {
    pub rows: Vec<HistoryRow>,
    pub bars: Vec<(u64, u64)>,
    pub first_day: u32,
}

impl Journal {
    pub fn want(&self, past: Past, today: u32) -> Want {
        let span = Span::new(past, today);
        // Nothing is kept before.
        let oldest = (today + 1).saturating_sub(KEPT);
        let here = |day: &u32| self.days.get(day).is_some_and(|held| held.read);
        let missing = |day: &u32| *day >= oldest && !here(day);
        Want {
            days: span.covers().filter(missing).collect(),
            span,
            clears: self.clears,
        }
    }

    /// Among what was read and what is held here. `path` is that of a program, and `countries`,
    /// those that can be named.
    // shortcut: it goes through all of it every time, about 120 ms with a million rows: move it to
    // the thread that reads if a machine ever gets here in normal use.
    pub fn find(
        &self,
        shelf: &Shelf,
        want: &Want,
        by: By,
        query: &Query,
        path: impl Fn(&str) -> Option<String>,
        countries: &[Country],
    ) -> Result<Found, Event> {
        let span = want.span;
        let countries = countries.iter();
        let table = RouteTable {
            countries: countries
                .filter_map(|country| Some((code(&country.code)?, country)))
                .collect(),
            spanish: query.spanish,
        };
        let search = Search::new(&query.filter, RouteTable::COLUMNS)?;
        let mut bars = vec![(0, 0); span.bars()];
        let mut groups: BTreeMap<Route, (Sum, (u32, u8))> = BTreeMap::new();
        let fits = |route: &Route| search.fits(&table, route);
        let mut add = |route: &Route, sum: Sum, last: (u32, u8)| {
            let mut route = route.clone();
            if by != By::Connection {
                (route.port, route.inbound, route.proto) = (0, false, Proto::Tcp);
            }
            if by != By::Country {
                route.country = None;
            }
            match by {
                By::Application => route.host.clear(),
                By::Destination => route.name.clear(),
                By::Country => (route.name, route.host) = Default::default(),
                By::Connection => {}
            }
            let group = groups.entry(route).or_default();
            group.0.add(sum);
            group.1 = group.1.max(last);
        };
        for (route, entry) in shelf.0.iter().filter(|(route, _)| fits(route)) {
            add(route, entry.sum, entry.last);
            for &(bar, (down, up)) in &entry.bars {
                (bars[bar].0, bars[bar].1) = (bars[bar].0 + down, bars[bar].1 + up);
            }
        }
        for (&day, held) in self.days.range(span.covers()) {
            for ((hour, route), sum) in held.rows.0.iter().filter(|((_, route), _)| fits(route)) {
                add(route, *sum, (day, *hour));
                let bar = &mut bars[span.bar(day, *hour)];
                (bar.0, bar.1) = (bar.0 + sum.down, bar.1 + sum.up);
            }
        }
        let row = |(route, (sum, last)): (Route, (Sum, (u32, u8)))| HistoryRow {
            path: path(&route.name),
            name: Some(route.name).filter(|name| !name.is_empty()),
            host: matches!(by, By::Connection | By::Destination).then_some(route.host),
            land: (by == By::Country).then(|| table.land(route.country)),
            // Those added up together have none.
            port: (by == By::Connection && route.port > 0).then_some(route.port),
            inbound: route.inbound,
            proto: (by == By::Connection).then_some(route.proto),
            connections: sum.connections,
            down_bytes: sum.down,
            up_bytes: sum.up,
            last_day: last.0,
            last_hour: last.1,
        };
        let sorted = Query {
            filter: String::new(), // it has already been searched
            ..query.clone()
        };
        let rows = groups.into_iter().map(row).collect();
        Ok(Found {
            rows: view::select(&HistoryTable(query.spanish), rows, &sorted)?,
            bars,
            first_day: span.first,
        })
    }
}

/// To search in it, before adding up.
struct RouteTable<'a> {
    countries: HashMap<Code, &'a Country>,
    spanish: bool,
}

impl RouteTable<'_> {
    fn land(&self, noted: Option<Code>) -> Land {
        match noted {
            None => Land::Unknown,
            Some(LOCAL) => Land::Local,
            Some(code) => Land::Country(match self.countries.get(&code) {
                Some(country) => Country::clone(country),
                // The list is no longer here, or not yet.
                None => {
                    let code = String::from_utf8_lossy(&code).into_owned();
                    let (es, en) = (code.clone(), code.clone());
                    Country { code, es, en }
                }
            }),
        }
    }

    fn country(&self, route: &Route) -> Option<&str> {
        match route.country? {
            // As the window calls it.
            LOCAL if self.spanish => Some("Red local"),
            LOCAL => Some("Local network"),
            code => Some(self.countries.get(&code)?.name(self.spanish)),
        }
    }
}

impl Table for RouteTable<'_> {
    type Item = Route;
    const COLUMNS: &'static [Column] = &[Column::Name, Column::Host, Column::Country, Column::Port];

    fn cell(&self, route: &Route, column: Column) -> Option<Cell> {
        match column {
            Column::Name => Some(Cell::text(&route.name)),
            Column::Host => Some(Cell::text(&route.host)),
            Column::Country => Some(Cell::text(self.country(route)?)),
            Column::Port => Some(Cell::Number(route.port.into())),
            _ => None,
        }
    }

    fn haystack(&self, route: &Route) -> String {
        let proto = match route.proto {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        };
        let country = self.country(route).unwrap_or_default();
        format!(
            "{}\n{}\n{}\n{proto}\n{country}",
            route.name, route.host, route.port
        )
    }

    fn tie(&self, _: &Route) -> u64 {
        0
    }
}

/// Whether the countries go in Spanish.
pub struct HistoryTable(pub bool);

impl Table for HistoryTable {
    type Item = HistoryRow;
    const COLUMNS: &'static [Column] = &[
        Column::Name,
        Column::Host,
        Column::Country,
        Column::Port,
        Column::Proto,
        Column::Direction,
        Column::Connections,
        Column::DownBytes,
        Column::UpBytes,
        Column::Total,
        Column::LastSeen,
    ];

    fn cell(&self, row: &HistoryRow, column: Column) -> Option<Cell> {
        Some(match column {
            Column::Name => Cell::text(row.name.as_deref()?),
            Column::Host => Cell::text(row.host.as_deref()?),
            Column::Country => match row.land.as_ref()? {
                Land::Country(country) => Cell::text(country.name(self.0)),
                Land::Local => Cell::text("local"),
                Land::Unknown => return None,
            },
            Column::Port => Cell::Number(row.port?.into()),
            Column::Proto => Cell::label(row.proto?),
            Column::Direction => Cell::text(match (row.port?, row.inbound) {
                (_, true) => "in",
                (_, false) => "out",
            }),
            Column::Connections => Cell::Number(row.connections.into()),
            Column::DownBytes => Cell::Number(row.down_bytes),
            Column::UpBytes => Cell::Number(row.up_bytes),
            Column::Total => Cell::Number(row.down_bytes + row.up_bytes),
            Column::LastSeen => Cell::Text(when(row.last_day, row.last_hour)),
            _ => return None,
        })
    }

    fn haystack(&self, _: &HistoryRow) -> String {
        String::new()
    }

    /// They already come in order.
    fn tie(&self, _: &HistoryRow) -> u64 {
        0
    }
}

/// Like `2026-12-24 15:00`.
fn when(day: u32, hour: u8) -> String {
    let (year, month, day) = date(day);
    format!("{year}-{month:02}-{day:02} {hour:02}:00")
}
