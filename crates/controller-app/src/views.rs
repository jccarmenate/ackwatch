//! Which columns each view has and what goes in each cell.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use controller_engine::{alerts::severity, places::far};
use controller_protocol::{
    Alert, AppStatus, By, Column, ConnectionRow, CustomRule, Endpoint, ErrorCode, Event, Exposure,
    FirewallRow, HistoryRow, Hours, Issue, Land, PacketRow, Period, Place, PortRow, ProcessKey,
    ProcessRow, Proto, Quota, RowState, Scope, Signature, SignatureStatus, TcpState, Traffic,
    TrafficRow, UsageRow, View, What, goes_by_services,
};

use crate::{
    alerts,
    firewall::shown,
    format::{UNKNOWN, age, bytes, duration, number, rate},
    history::{self, Story},
    look::Light,
    rules::blank,
    texts::{Lang, Texts},
};

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum Tone {
    #[default]
    Normal,
    Quiet,
    Down,
    Up,
}

#[derive(Debug, Clone, Default)]
pub struct Cell {
    /// The program whose icon goes in front. Empty: it is not known which one it is.
    pub icon: Option<String>,
    pub text: String,
    pub tone: Tone,
    /// In front.
    pub light: Option<Light>,
    /// Tree indent.
    pub indent: f32,
    /// In small type, after it.
    pub note: String,
    /// In a box, after it.
    pub mark: Option<&'static str>,
    pub help: Option<&'static str>,
    pub spark: Option<Vec<u32>>,
}

impl Cell {
    /// What is copied and what someone who cannot see the table hears.
    pub fn plain(&self) -> String {
        let parts = [&self.text, &self.note, self.mark.unwrap_or_default()];
        let parts: Vec<_> = parts.into_iter().filter(|part| !part.is_empty()).collect();
        parts.join(" ")
    }
}

impl<T: Into<String>> From<T> for Cell {
    fn from(text: T) -> Self {
        Self {
            text: text.into(),
            ..Self::default()
        }
    }
}

/// An open connection, to close it.
#[derive(Debug, Clone, PartialEq)]
pub struct Tie {
    pub id: u64,
    /// Who with.
    pub with: String,
    /// Windows can close one like this.
    pub able: bool,
}

#[derive(Clone, Default)]
pub struct Line {
    pub id: String,
    pub process: Option<ProcessKey>,
    /// The program's file name, and where it is.
    pub name: Option<String>,
    pub path: Option<String>,
    /// The Windows services inside its process.
    pub services: Vec<String>,
    pub quota: Option<Quota>,
    /// Its usage is not counted.
    pub ignored: bool,
    pub hours: Option<Hours>,
    /// The rule that would block a connection like this one.
    pub rule: Option<CustomRule>,
    /// The conversation it is, or is part of, and what it is called.
    pub talk: Option<(u32, String)>,
    pub tie: Option<Tie>,
    /// The alert it is.
    pub alert: Option<Alert>,
    /// The address on the Internet that it is about.
    pub site: Option<String>,
    pub state: RowState,
    /// It says that something went wrong.
    pub flaw: bool,
    /// Which of the marks finds it.
    pub mark: Option<u8>,
    pub cells: Vec<Cell>,
}

pub struct Page {
    pub total: usize,
    pub offset: usize,
    pub lines: Vec<Line>,
    /// Of the history, what is not rows.
    pub story: Option<Story>,
    /// It cannot be searched like that: why, and which part of it.
    pub refused: Option<(ErrorCode, String)>,
}

pub struct ColumnDef {
    pub id: Column,
    pub label: fn(&'static Texts) -> &'static str,
    pub width: f32,
    pub end: bool,
}

impl ColumnDef {
    /// Whether it is empty when traffic is not measured.
    fn measured(&self) -> bool {
        use Column::{DownBytes, DownRate, Recent, Retransmits, Rtt, UpBytes, UpRate};
        let ids = [
            DownRate,
            UpRate,
            Recent,
            DownBytes,
            UpBytes,
            Rtt,
            Retransmits,
        ];
        ids.contains(&self.id)
    }
}

const fn column(
    id: Column,
    label: fn(&'static Texts) -> &'static str,
    width: f32,
    end: bool,
) -> ColumnDef {
    ColumnDef {
        id,
        label,
        width,
        end,
    }
}

static PROCESSES: [ColumnDef; 11] = [
    column(Column::Name, |t| t.program, 260.0, false),
    column(Column::DownRate, |t| t.down_rate, 90.0, true),
    column(Column::UpRate, |t| t.up_rate, 90.0, true),
    column(Column::Recent, |t| t.spark, 120.0, true),
    column(Column::Connections, |t| t.connections, 100.0, true),
    column(Column::Ports, |t| t.ports, 76.0, true),
    column(Column::DownBytes, |t| t.down_bytes, 84.0, true),
    column(Column::UpBytes, |t| t.up_bytes, 84.0, true),
    column(Column::Pid, |t| t.pid, 64.0, true),
    column(Column::Signature, |t| t.signature, 200.0, false),
    column(Column::User, |t| t.user, 150.0, false),
];

static CONNECTIONS: [ColumnDef; 12] = [
    column(Column::Name, |t| t.program, 200.0, false),
    // It also carries the address, but it sorts by the domain.
    // With the state, it fits in a process's detail.
    column(Column::Host, |t| t.remote, 270.0, false),
    column(Column::State, |t| t.state, 140.0, false),
    column(Column::Country, |t| t.country, 120.0, false),
    column(Column::Owner, |t| t.owner, 180.0, false),
    column(Column::DownBytes, |t| t.down_bytes, 80.0, true),
    column(Column::UpBytes, |t| t.up_bytes, 80.0, true),
    column(Column::Age, |t| t.age, 86.0, true),
    column(Column::Rtt, |t| t.rtt, 60.0, true),
    column(Column::Retransmits, |t| t.retransmits, 80.0, true),
    column(Column::Proto, |t| t.proto, 76.0, false),
    column(Column::Local, |t| t.local, 190.0, false),
];

static PORTS: [ColumnDef; 6] = [
    column(Column::Port, |t| t.port, 80.0, false),
    column(Column::Proto, |t| t.proto, 80.0, false),
    column(Column::Exposure, |t| t.exposure, 220.0, false),
    column(Column::Name, |t| t.program, 300.0, false),
    column(Column::Address, |t| t.address, 280.0, false),
    column(Column::Pid, |t| t.pid, 80.0, true),
];

// They fit in the narrowest window.
static PACKETS: [ColumnDef; 9] = [
    column(Column::Time, |t| t.time, 96.0, true),
    column(Column::Name, |t| t.program, 170.0, false),
    column(Column::Direction, |t| t.direction, 70.0, false),
    column(Column::Source, |t| t.source, 170.0, false),
    column(Column::Destination, |t| t.destination, 170.0, false),
    column(Column::Proto, |t| t.proto, 80.0, false),
    column(Column::Bytes, |t| t.size, 74.0, true),
    column(Column::Issue, |t| t.issue, 130.0, false),
    column(Column::Info, |t| t.contents, 200.0, false),
];

/// Packets added up. Which ones are shown depends on by what.
static TRAFFIC: [ColumnDef; 11] = [
    column(Column::Name, |t| t.program, 210.0, false),
    column(Column::Remote, |t| t.talk_remote, 250.0, false),
    column(Column::Country, |t| t.country, 120.0, false),
    column(Column::Owner, |t| t.owner, 180.0, false),
    column(Column::Proto, |t| t.proto, 90.0, false),
    column(Column::Packets, |t| t.packets, 90.0, true),
    column(Column::Losses, |t| t.losses, 150.0, true),
    column(Column::DownBytes, |t| t.received, 90.0, true),
    column(Column::UpBytes, |t| t.sent, 90.0, true),
    column(Column::Total, |t| t.history_total, 90.0, true),
    column(Column::Duration, |t| t.duration, 90.0, true),
];

// They fit in the narrowest window.
static USAGE: [ColumnDef; 6] = [
    column(Column::Name, |t| t.program, 240.0, false),
    column(Column::Today, |t| t.today, 90.0, true),
    column(Column::Total, |t| t.month, 140.0, true),
    column(Column::DownBytes, |t| t.month_down, 150.0, true),
    column(Column::UpBytes, |t| t.month_up, 150.0, true),
    column(Column::Quota, |t| t.quota, 260.0, false),
];

// They fit in the narrowest window.
static HISTORY: [ColumnDef; 10] = [
    column(Column::Country, |t| t.country, 240.0, false),
    column(Column::Name, |t| t.program, 200.0, false),
    column(Column::Host, |t| t.destination, 260.0, false),
    column(Column::Port, |t| t.port, 130.0, false),
    column(Column::Proto, |t| t.proto, 76.0, false),
    column(Column::Connections, |t| t.connections, 90.0, true),
    column(Column::DownBytes, |t| t.received, 86.0, true),
    column(Column::UpBytes, |t| t.sent, 86.0, true),
    column(Column::Total, |t| t.history_total, 86.0, true),
    column(Column::LastSeen, |t| t.history_last, 110.0, true),
];

static FIREWALL: [ColumnDef; 8] = [
    column(Column::Name, |t| t.program, 200.0, false),
    column(Column::Status, |t| t.state, 215.0, false),
    column(Column::Hours, |t| t.hours, 200.0, false),
    column(Column::Remote, |t| t.remote, 220.0, false),
    column(Column::Attempts, |t| t.attempts, 90.0, true),
    column(Column::LastSeen, |t| t.last_seen, 110.0, true),
    column(Column::Signature, |t| t.signature, 220.0, false),
    column(Column::Path, |t| t.path, 400.0, false),
];

static ALERTS: [ColumnDef; 7] = [
    column(Column::LastSeen, |t| t.alert_when, 110.0, false),
    column(Column::Severity, |t| t.severity, 100.0, false),
    column(Column::Alert, |t| t.alert, 150.0, false),
    column(Column::Name, |t| t.program, 180.0, false),
    column(Column::Info, |t| t.alert_details, 280.0, false),
    column(Column::Signature, |t| t.signature, 200.0, false),
    column(Column::Path, |t| t.path, 300.0, false),
];

/// What decides which columns are shown.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Shape {
    pub view: View,
    /// Inside a process's detail: those that say which one it is are not needed.
    pub nested: bool,
    /// Traffic is measured: otherwise some would be empty.
    pub measured: bool,
    /// There are lists with the place of each address: the same.
    pub placed: bool,
    /// What makes a row of the history: what it adds up is not a column.
    pub by: By,
    /// The same, when packets are added up.
    pub sums: Option<Traffic>,
}

impl Shape {
    fn all(self) -> &'static [ColumnDef] {
        match self.view {
            View::Processes => &PROCESSES,
            View::Connections => &CONNECTIONS,
            View::Ports => &PORTS,
            View::Packets if self.sums.is_some() => &TRAFFIC,
            View::Packets => &PACKETS,
            View::Usage => &USAGE,
            View::History => &HISTORY,
            View::Firewall => &FIREWALL,
            View::Network => &[],
            View::Alerts => &ALERTS,
        }
    }

    fn shows(self, column: &ColumnDef) -> bool {
        let who = matches!(column.id, Column::Name | Column::Pid);
        let place = matches!(column.id, Column::Country | Column::Owner);
        let added = match (self.view, self.sums) {
            (View::Packets, Some(Traffic::Applications)) => {
                place || matches!(column.id, Column::Remote | Column::Proto | Column::Losses)
            }
            (View::Packets, Some(Traffic::Protocols)) => {
                place || matches!(column.id, Column::Name | Column::Remote | Column::Losses)
            }
            (View::History, _) => match self.by {
                By::Connection => place,
                By::Application => {
                    place || matches!(column.id, Column::Host | Column::Port | Column::Proto)
                }
                By::Destination => {
                    place || matches!(column.id, Column::Name | Column::Port | Column::Proto)
                }
                By::Country => matches!(
                    column.id,
                    Column::Name | Column::Host | Column::Port | Column::Proto
                ),
            },
            _ => false,
        };
        // The history keeps the country, and says it when it was not known.
        let placed = self.placed || self.view == View::History;
        let known = (self.measured || !column.measured()) && (placed || !place);
        !(self.nested && who) && !added && known
    }

    pub fn columns(self) -> Vec<&'static ColumnDef> {
        let columns = self.all().iter();
        columns.filter(|column| self.shows(column)).collect()
    }

    /// The column that takes the leftover width.
    pub fn grows(self) -> Column {
        match self.view {
            View::Connections => Column::Host,
            View::History => match self.by {
                By::Connection | By::Destination => Column::Host,
                By::Application => Column::Name,
                By::Country => Column::Country,
            },
            View::Ports if self.nested => Column::Address,
            View::Firewall => Column::Path,
            View::Alerts => Column::Info,
            View::Packets => match self.sums {
                None => Column::Info,
                Some(Traffic::Applications) => Column::Name,
                Some(Traffic::Protocols) => Column::Proto,
                Some(_) => Column::Remote,
            },
            _ => Column::Name,
        }
    }
}

/// `None` if they are not rows.
pub fn page(event: Event, shape: Shape, lang: Lang, now_ms: u64) -> Option<Page> {
    let (mut story, mut refused) = (None, None);
    let (total, offset, mut lines) = match event {
        Event::Error { code, message }
            if matches!(code, ErrorCode::NoField | ErrorCode::BadValue) =>
        {
            refused = Some((code, message));
            (0, 0, Vec::new())
        }
        Event::ProcessRows {
            total,
            offset,
            rows,
        } => (total, offset, lines(rows, |row| process(row, lang))),
        Event::ConnectionRows {
            total,
            offset,
            rows,
        } => {
            let line = |row| connection(row, lang, now_ms);
            (total, offset, lines(rows, line))
        }
        Event::PortRows {
            total,
            offset,
            rows,
        } => (total, offset, lines(rows, |row| port(row, lang))),
        Event::PacketRows {
            total,
            offset,
            rows,
        } => (total, offset, lines(rows, |row| packet(row, lang))),
        Event::TrafficRows {
            total,
            offset,
            rows,
        } => (total, offset, lines(rows, |row| traffic(row, lang))),
        Event::UsageRows {
            total,
            offset,
            rows,
        } => (total, offset, lines(rows, |row| usage(row, lang))),
        Event::HistoryRows {
            total,
            offset,
            rows,
            bars,
            first_day,
            loading,
            keeping,
        } => {
            let both = bars.iter().flat_map(|(down, up)| [*down, *up]);
            let all = both.fold(0, u64::saturating_add);
            story = Some(Story {
                bars,
                first_day,
                loading,
                keeping,
            });
            (total, offset, lines(rows, |row| past(row, all, lang)))
        }
        Event::FirewallRows {
            total,
            offset,
            rows,
        } => (total, offset, lines(rows, |row| app(row, lang, now_ms))),
        Event::AlertRows {
            total,
            offset,
            rows,
        } => (total, offset, lines(rows, |row| alert(row, lang, now_ms))),
        _ => return None,
    };
    for line in &mut lines {
        let mut columns = shape.all().iter();
        line.cells
            .retain(|_| columns.next().is_some_and(|column| shape.shows(column)));
    }
    Some(Page {
        total: total as usize,
        offset: offset as usize,
        lines,
        story,
        refused,
    })
}

fn lines<R>(rows: Vec<R>, line: impl Fn(R) -> Line) -> Vec<Line> {
    rows.into_iter().map(line).collect()
}

fn key_id(key: Option<ProcessKey>) -> String {
    key.map_or(String::new(), |key| {
        format!("{}-{}", key.pid, key.started_ms)
    })
}

fn process(row: ProcessRow, lang: Lang) -> Line {
    let speed = |value: Option<u64>, tone| Cell {
        tone: if value.unwrap_or(0) > 0 {
            tone
        } else {
            Tone::Quiet
        },
        ..rate(value, lang).into()
    };
    Line {
        id: key_id(Some(row.key)),
        process: Some(row.key),
        name: Some(row.name.clone()),
        path: row.path.clone(),
        state: row.state,
        cells: vec![
            Cell {
                indent: f32::from(row.depth) * 14.0,
                ..program(Some(&row.name), &row.services, &row.path)
            },
            speed(row.down_rate, Tone::Down),
            speed(row.up_rate, Tone::Up),
            Cell {
                spark: Some(row.spark),
                ..Cell::default()
            },
            row.connections.to_string().into(),
            row.ports.to_string().into(),
            bytes(row.down_bytes, lang).into(),
            bytes(row.up_bytes, lang).into(),
            row.key.pid.to_string().into(),
            signature(&row.signature, lang).into(),
            row.user.unwrap_or(UNKNOWN.into()).into(),
        ],
        services: row.services,
        ..Line::default()
    }
}

/// What it is called, and what goes after it in small type.
pub fn title(name: &str, services: &[String]) -> (String, String) {
    let hosted = services.join(", ");
    match goes_by_services(name, services) {
        true => (hosted, name.into()),
        false => (name.into(), hosted),
    }
}

fn program(name: Option<&str>, services: &[String], path: &Option<String>) -> Cell {
    let (text, note) = title(name.unwrap_or(UNKNOWN), services);
    Cell {
        icon: Some(path.clone().unwrap_or_default()),
        note,
        ..text.into()
    }
}

/// The address, if it can be asked about outside. The machine itself or its network, nobody knows.
fn site(address: Option<IpAddr>) -> Option<String> {
    Some(far(address?)?.to_string())
}

/// The same, marked if its network has a bad name.
fn judged(cell: Cell, place: Option<&Place>, lang: Lang) -> Cell {
    let t = lang.t();
    match place.is_some_and(|place| place.listed.is_some()) {
        true => Cell {
            mark: Some(t.listed_mark),
            help: Some(t.listed_mark_help),
            ..cell
        },
        false => cell,
    }
}

/// The country and the owner.
pub fn place(place: Option<&Place>, lang: Lang) -> [Cell; 2] {
    let country = place.and_then(|place| place.country.as_ref());
    let country = country.map(|country| country.name(lang == Lang::Es));
    let owner = place.and_then(|place| place.owner.as_deref());
    [country, owner].map(|name| name.unwrap_or(UNKNOWN).into())
}

fn connection(row: ConnectionRow, lang: Lang, now_ms: u64) -> Line {
    let t = lang.t();
    let (mark, help) = match row.scope {
        // That of the VPN goes with its program, which is always in view.
        Scope::Network | Scope::Carrier => (None, None),
        Scope::Tunnel => (Some(t.scope_tunnel), Some(t.scope_tunnel_help)),
        Scope::Loopback => (Some(t.scope_loopback), Some(t.scope_loopback_help)),
    };
    let rtt = |us: u32| format!("{} ms", number(f64::from(us) / 1_000.0, 0, lang));
    let address = endpoint(&row.remote);
    let site = site(row.remote.ip.parse().ok());
    let [country, owner] = place(row.place.as_ref(), lang);
    // What stays inside the machine is not touched.
    let outside = row.scope != Scope::Loopback && row.remote.port > 0;
    let rule = outside.then(|| CustomRule {
        // By name, so that it holds after an update.
        programs: row.process_name.clone().into_iter().collect(),
        remote: vec![match &row.host {
            Some(host) if !host.guess => host.name.clone(),
            _ => row.remote.ip.clone(),
        }],
        remote_ports: vec![row.remote.port.to_string()],
        proto: Some(row.proto),
        ..blank()
    });
    let ipv4 = [&row.local, &row.remote].map(|end| end.ip.parse::<Ipv4Addr>().is_ok());
    let tie = Tie {
        id: row.id,
        with: match &row.host {
            Some(host) => host.name.clone(),
            None => address.clone(),
        },
        able: row.proto == Proto::Tcp && ipv4 == [true, true],
    };
    let remote = match row.host {
        Some(host) => Cell {
            tone: if host.guess {
                Tone::Quiet
            } else {
                Tone::Normal
            },
            note: address,
            help: host.guess.then_some(t.host_guess_help),
            ..host.name.into()
        },
        None => address.into(),
    };
    let state = row.tcp_state.map(|state| tcp_state(state, t));
    let carrier = row.scope == Scope::Carrier;
    let cells = vec![
        Cell {
            mark: carrier.then_some(t.scope_carrier),
            help: carrier.then_some(t.scope_carrier_help),
            ..program(row.process_name.as_deref(), &row.services, &row.path)
        },
        judged(remote, row.place.as_ref(), lang),
        state.unwrap_or(UNKNOWN.into()),
        country,
        owner,
        bytes(row.down_bytes, lang).into(),
        bytes(row.up_bytes, lang).into(),
        row.since_ms
            .map_or(UNKNOWN.into(), |since| age(since, now_ms))
            .into(),
        row.rtt_us.map_or(UNKNOWN.into(), rtt).into(),
        row.retransmits
            .map_or(UNKNOWN.into(), |count| count.to_string())
            .into(),
        format!("{:?}", row.proto).to_uppercase().into(),
        Cell {
            mark,
            help,
            ..endpoint(&row.local).into()
        },
    ];
    Line {
        id: row.id.to_string(),
        process: row.process,
        name: row.process_name,
        path: row.path,
        services: row.services,
        rule,
        tie: (row.state != RowState::Closed).then_some(tie),
        site,
        state: row.state,
        cells,
        ..Line::default()
    }
}

fn packet(row: PacketRow, lang: Lang) -> Line {
    let t = lang.t();
    // Every digit: they are compared with each other.
    let time = format!("{}.{:06}", row.at_us / 1_000_000, row.at_us % 1_000_000);
    let known = row.process_name.as_deref();
    let pid = row.pid.map(|pid| format!("PID {pid}"));
    let direction = match row.inbound {
        Some(true) => Cell {
            tone: Tone::Down,
            ..t.packet_in.into()
        },
        Some(false) => Cell {
            tone: Tone::Up,
            ..t.packet_out.into()
        },
        None => UNKNOWN.into(),
    };
    let or_unknown = |text: Option<String>| Cell::from(text.unwrap_or(UNKNOWN.into()));
    let remote = match row.inbound {
        Some(true) => &row.source,
        _ => &row.destination,
    };
    let talk = row.conversation.map(|id| (id, with(known, remote, t)));
    let cells = vec![
        match lang {
            Lang::Es => time.replace('.', ","),
            Lang::En => time,
        }
        .into(),
        program(known.or(pid.as_deref()), &row.services, &row.path),
        direction,
        or_unknown(row.source),
        or_unknown(row.destination),
        or_unknown(Some(row.protocol).filter(|name| !name.is_empty())),
        bytes(Some(row.bytes.into()), lang).into(),
        row.issue.map_or(Cell::default(), |issue| Cell {
            help: Some(match issue {
                Issue::Repeated => t.issue_repeated,
                Issue::Missing => t.issue_missing,
                Issue::NotCaptured => t.issue_not_captured,
                Issue::NoAnswer => t.issue_no_answer,
                Issue::Refused => t.issue_refused,
                Issue::Cut => t.issue_cut,
            }),
            ..issue.name(lang == Lang::Es).into()
        }),
        row.info.into(),
    ];
    Line {
        id: row.id.to_string(),
        process: row.process,
        name: row.process_name,
        path: row.path,
        talk,
        // What the capture itself missed is not a fault of the network.
        flaw: row.issue.is_some_and(|issue| issue != Issue::NotCaptured),
        mark: row.mark,
        cells,
        ..Line::default()
    }
}

/// What a conversation is called.
fn with(name: Option<&str>, remote: &Option<String>, t: &'static Texts) -> String {
    let remote = remote.as_deref().unwrap_or(UNKNOWN);
    match name {
        Some(name) => t
            .talk_with
            .replace("{name}", name)
            .replace("{remote}", remote),
        None => remote.into(),
    }
}

fn traffic(row: TrafficRow, lang: Lang) -> Line {
    let known = row.process_name.as_deref();
    let pid = row.pid.map(|pid| format!("PID {pid}"));
    let or_unknown = |text: Option<String>| Cell::from(text.unwrap_or(UNKNOWN.into()));
    // Not every packet says which way it goes.
    let sided = row.down_bytes + row.up_bytes > 0;
    let side = |value| Cell::from(bytes(sided.then_some(value), lang));
    let remote = row.remote.as_ref().and_then(|end| end.parse().ok());
    let site = site(remote.map(|end: SocketAddr| end.ip()));
    let [country, owner] = place(row.place.as_ref(), lang);
    let talk = row.conversation;
    let talk = talk.map(|id| (id, with(known, &row.remote, lang.t())));
    let id = match row.conversation {
        Some(id) => id.to_string(),
        None => format!("{known:?},{pid:?},{}", row.protocol),
    };
    let cells = vec![
        program(known.or(pid.as_deref()), &row.services, &row.path),
        judged(or_unknown(row.remote), row.place.as_ref(), lang),
        country,
        owner,
        or_unknown(Some(row.protocol).filter(|name| !name.is_empty())),
        row.packets.to_string().into(),
        losses(row.losses, row.packets, lang).into(),
        side(row.down_bytes),
        side(row.up_bytes),
        bytes(Some(row.bytes), lang).into(),
        duration(row.duration_us, lang).into(),
    ];
    Line {
        id,
        name: row.process_name,
        path: row.path,
        talk,
        site,
        cells,
        ..Line::default()
    }
}

/// How many, and of every hundred.
fn losses(lost: u32, packets: u32, lang: Lang) -> String {
    if lost == 0 {
        return String::new();
    }
    let share = f64::from(lost) * 100.0 / f64::from(packets);
    let text = match share < 0.1 {
        true => format!("{lost} (<0.1 %)"),
        false => format!("{lost} ({share:.1} %)"),
    };
    match lang {
        Lang::Es => text.replace('.', ","),
        Lang::En => text,
    }
}

fn port(row: PortRow, lang: Lang) -> Line {
    let t = lang.t();
    let told = |text: &'static str, help| Cell {
        help: Some(help),
        ..text.into()
    };
    let exposure = match row.exposure {
        Exposure::Local => Cell {
            tone: Tone::Quiet,
            ..t.exposure_local.into()
        },
        Exposure::Exposed => told(t.exposure_exposed, t.exposure_exposed_help),
        Exposure::ExposedFirewallOff => told(t.exposure_exposed, t.exposure_off_help),
        Exposure::ExposedToSome => told(t.exposure_some, t.exposure_some_help),
        Exposure::ExposedUnknown => told(t.exposure_unknown, t.exposure_unknown_help),
        Exposure::Filtered => Cell {
            tone: Tone::Quiet,
            ..told(t.exposure_blocked, t.exposure_blocked_help)
        },
    };
    let owner = key_id(row.process);
    let cells = vec![
        row.port.to_string().into(),
        format!("{:?}", row.proto).to_uppercase().into(),
        exposure,
        program(row.process_name.as_deref(), &row.services, &row.path),
        row.addresses.join(", ").into(),
        row.process
            .map_or(UNKNOWN.into(), |key| key.pid.to_string())
            .into(),
    ];
    Line {
        id: format!("{:?},{},{owner}", row.proto, row.port),
        process: row.process,
        name: row.process_name,
        path: row.path,
        services: row.services,
        state: row.state,
        cells,
        ..Line::default()
    }
}

pub fn period(period: Period, t: &'static Texts) -> &'static str {
    match period {
        Period::Day => t.quota_day,
        Period::Month => t.quota_month,
    }
}

pub fn against(used: Option<u64>, quota: Quota, lang: Lang) -> String {
    let text = lang.t().quota_used.replace("{used}", &bytes(used, lang));
    text.replace("{limit}", &bytes(Some(quota.bytes), lang))
}

fn quota(row: &UsageRow, lang: Lang) -> Cell {
    let t = lang.t();
    let Some(quota) = row.quota else {
        return Cell::default();
    };
    let used = row.against(quota);
    let out = used.is_some_and(|used| used >= quota.bytes);
    let help = match quota.block {
        true => t.quota_out_blocks,
        false => t.quota_out_tells,
    };
    Cell {
        note: period(quota.period, t).into(),
        mark: out.then_some(t.quota_out),
        help: out.then_some(help),
        ..against(used, quota, lang).into()
    }
}

fn usage(row: UsageRow, lang: Lang) -> Line {
    // What was counted before would look like all of it.
    let known = |value: Option<u64>| bytes(value.filter(|_| !row.ignored), lang).into();
    let cells = vec![
        program(Some(&row.name), &[], &row.path),
        known(row.today),
        known(Some(row.total)),
        known(Some(row.down_bytes)),
        known(Some(row.up_bytes)),
        match row.ignored {
            true => Cell {
                tone: Tone::Quiet,
                ..lang.t().ignored.into()
            },
            false => quota(&row, lang),
        },
    ];
    Line {
        id: row.name.clone(),
        name: Some(row.name),
        path: row.path,
        quota: row.quota,
        ignored: row.ignored,
        cells,
        ..Line::default()
    }
}

/// Where it was, and how much of `all` it is.
fn land(row: &HistoryRow, all: u64, lang: Lang) -> Cell {
    let t = lang.t();
    let share = row.down_bytes.saturating_add(row.up_bytes) as f64 / all.max(1) as f64 * 100.0;
    let note = match share < 1.0 {
        true => "< 1 %".into(),
        false => format!("{} %", number(share, 0, lang)),
    };
    let (name, help) = match &row.land {
        Some(Land::Country(country)) => (country.name(lang == Lang::Es), None),
        Some(Land::Local) => (t.history_local, None),
        Some(Land::Unknown) => (t.history_unknown, Some(t.history_unknown_help)),
        None => return Cell::default(),
    };
    Cell {
        note,
        help,
        ..name.into()
    }
}

/// `all`: what moved in that time, among what was searched for.
fn past(row: HistoryRow, all: u64, lang: Lang) -> Line {
    let t = lang.t();
    let count = |value| Cell::from(bytes(Some(value), lang));
    let or_unknown = |text: Option<String>| Cell::from(text.unwrap_or(UNKNOWN.into()));
    let port = row.port.map(|port| port.to_string());
    let proto = row.proto.map(|proto| format!("{proto:?}").to_uppercase());
    let id = format!(
        "{:?},{:?},{:?},{port:?},{proto:?},{}",
        row.name, row.host, row.land, row.inbound
    );
    let last = history::day(row.last_day, t);
    let cells = vec![
        land(&row, all, lang),
        program(row.name.as_deref(), &[], &row.path),
        match row.host.as_deref() {
            Some("") => Cell {
                tone: Tone::Quiet,
                help: Some(t.history_rest_help),
                ..t.history_rest.into()
            },
            _ => or_unknown(row.host),
        },
        Cell {
            note: if row.inbound { t.history_own } else { "" }.into(),
            help: row.inbound.then_some(t.history_own_help),
            ..or_unknown(port)
        },
        or_unknown(proto),
        row.connections.to_string().into(),
        count(row.down_bytes),
        count(row.up_bytes),
        count(row.down_bytes.saturating_add(row.up_bytes)),
        format!("{last}, {}:00", row.last_hour).into(),
    ];
    Line {
        id,
        name: row.name,
        path: row.path,
        cells,
        ..Line::default()
    }
}

pub fn clock(minute: u16) -> String {
    format!("{:02}:{:02}", minute / 60, minute % 60)
}

pub fn hours(hours: Hours, t: &'static Texts) -> Cell {
    let days = t.days.split(' ').zip(hours.days);
    let days: Vec<_> = days.filter(|(_, on)| *on).map(|(day, _)| day).collect();
    Cell {
        note: match days.len() {
            7 => t.every_day.into(),
            _ => days.join(" "),
        },
        ..format!("{}–{}", clock(hours.from), clock(hours.to)).into()
    }
}

fn app(row: FirewallRow, lang: Lang, now_ms: u64) -> Line {
    let t = lang.t();
    let status = match row.status {
        AppStatus::Pending => t.pending,
        AppStatus::Allowed => t.allowed,
        AppStatus::Blocked => t.blocked,
        AppStatus::OverQuota => t.over_quota,
        AppStatus::OffHours => t.off_hours,
        AppStatus::Temporary => t.allowed,
    };
    // Rounded up: an hour just given is not 59 minutes.
    let left = row.until_ms.map(|until| age(now_ms, until + 59_999));
    let left = left.map(|left| t.time_left.replace("{time}", &left));
    let notes = [left, row.ruled.then(|| t.ruled.into())];
    let remote = row.remote.as_ref();
    let last = row.last_ms.map(|last| age(last, now_ms));
    let path = Some(row.path.clone());
    let site = site(remote.and_then(|end| end.ip.parse().ok()));
    Line {
        cells: vec![
            program(Some(&row.name), &[], &path),
            Cell {
                light: Some(shown(&row).into()),
                note: notes.into_iter().flatten().collect::<Vec<_>>().join(", "),
                help: row.ruled.then_some(t.ruled_help),
                ..status.into()
            },
            row.hours.map_or(Cell::default(), |own| hours(own, t)),
            remote.map_or(UNKNOWN.into(), endpoint).into(),
            row.attempts.to_string().into(),
            last.unwrap_or(UNKNOWN.into()).into(),
            signature(&row.signature, lang).into(),
            row.path.clone().into(),
        ],
        id: row.path,
        name: Some(row.name),
        path,
        hours: row.hours,
        site,
        ..Line::default()
    }
}

fn alert(row: Alert, lang: Lang, now_ms: u64) -> Line {
    let (kind, help) = alerts::kind(row.what.kind(), lang.t());
    let remote = match &row.what {
        What::Connected { remote, .. } | What::Listed { remote, .. } => remote.as_ref(),
        _ => None,
    };
    let site = site(remote.and_then(|end| end.ip.parse().ok()));
    let who = row.name.as_deref();
    let matters = severity(&row);
    let signature = row.signature.as_ref();
    Line {
        id: row.id.to_string(),
        cells: vec![
            age(row.at_ms, now_ms).into(),
            Cell {
                light: Some(matters.into()),
                help: Some(alerts::why(&row, lang.t())),
                ..alerts::level(matters, lang.t()).into()
            },
            Cell {
                help: Some(help),
                ..kind.into()
            },
            who.map_or(Cell::default(), |who| program(Some(who), &[], &row.path)),
            alerts::details(&row.what, lang).into(),
            signature.map_or(Cell::default(), |own| self::signature(own, lang).into()),
            row.path.clone().unwrap_or_default().into(),
        ],
        name: row.name.clone(),
        path: row.path.clone(),
        site,
        state: match row.seen {
            true => RowState::Normal,
            false => RowState::New,
        },
        alert: Some(row),
        ..Line::default()
    }
}

pub fn endpoint(end: &Endpoint) -> String {
    if end.ip.contains(':') {
        format!("[{}]:{}", end.ip, end.port)
    } else {
        format!("{}:{}", end.ip, end.port)
    }
}

/// In plain words. As `netstat` writes it, in the help: that is what people search for.
fn tcp_state(state: TcpState, t: &'static Texts) -> Cell {
    let (text, netstat) = match state {
        TcpState::Listen => (t.tcp_listening, "LISTEN"),
        TcpState::SynSent => (t.tcp_opening, "SYN_SENT"),
        TcpState::SynReceived => (t.tcp_opening, "SYN_RECEIVED"),
        TcpState::Established => (t.tcp_open, "ESTABLISHED"),
        TcpState::FinWait1 => (t.tcp_closing, "FIN_WAIT_1"),
        TcpState::FinWait2 => (t.tcp_closing, "FIN_WAIT_2"),
        TcpState::Closing => (t.tcp_closing, "CLOSING"),
        TcpState::LastAck => (t.tcp_closing, "LAST_ACK"),
        TcpState::CloseWait => (t.tcp_left, "CLOSE_WAIT"),
        TcpState::TimeWait => (t.tcp_closed, "TIME_WAIT"),
        TcpState::Closed => (t.tcp_closed, "CLOSED"),
    };
    Cell {
        help: Some(netstat),
        ..text.into()
    }
}

pub fn signature(signature: &Signature, lang: Lang) -> String {
    let t = lang.t();
    match (signature.status, &signature.signer) {
        (SignatureStatus::Unknown, _) => UNKNOWN.into(),
        (SignatureStatus::Valid, Some(signer)) => t.sig_valid_by.replace("{signer}", signer),
        (SignatureStatus::Valid, None) => t.sig_valid.into(),
        (SignatureStatus::Unsigned, _) => t.sig_unsigned.into(),
        (SignatureStatus::Invalid, _) => t.sig_invalid.into(),
        (SignatureStatus::Pending, _) => t.sig_pending.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_of_services_goes_by_them() {
        let services = ["Windows Update".to_string(), "DNS Client".to_string()];
        let shown = |name, services| title(name, services);
        let hosted = ("Windows Update, DNS Client".into(), "svchost.exe".into());
        assert_eq!(shown("svchost.exe", &services), hosted);
        let own = ("lsass.exe".into(), "Windows Update".into());
        assert_eq!(shown("lsass.exe", &services[..1]), own);
        let bare = ("svchost.exe".into(), String::new());
        assert_eq!(shown("svchost.exe", &[]), bare);
    }

    #[test]
    fn states_are_words_and_keep_the_known_name() {
        for (lang, word) in [(Lang::Es, "Abierta"), (Lang::En, "Open")] {
            let cell = tcp_state(TcpState::Established, lang.t());
            assert_eq!((&*cell.text, cell.help), (word, Some("ESTABLISHED")));
        }
    }

    #[test]
    fn hidden_columns_leave_no_cell() {
        for view in [
            View::Processes,
            View::Connections,
            View::Ports,
            View::Packets,
            View::Usage,
            View::History,
            View::Firewall,
            View::Alerts,
        ] {
            for (nested, measured, placed, sums) in [
                (false, true, true, None),
                (false, false, false, None),
                (true, true, false, None),
                (true, false, true, None),
                (false, true, true, Some(Traffic::Conversations)),
                (false, true, false, Some(Traffic::Conversations)),
                (false, true, true, Some(Traffic::Applications)),
                (false, true, true, Some(Traffic::Protocols)),
            ] {
                let query = controller_protocol::Query {
                    view,
                    filter: String::new(),
                    sort: None,
                    process: None,
                    active: false,
                    reach: None,
                    past: None,
                    traffic: sums,
                    severity: None,
                    marks: vec![],
                    spanish: false,
                    offset: 0,
                    limit: 10,
                };
                let shape = Shape {
                    view,
                    nested,
                    measured,
                    placed,
                    by: By::Connection,
                    sums,
                };
                let mut fake = crate::fake::Fake::default();
                let event = fake
                    .ask(controller_protocol::Command::Query(query))
                    .remove(0);
                let page = page(event, shape, Lang::Es, 0).unwrap();
                assert!(!page.lines.is_empty());
                for line in &page.lines {
                    assert_eq!(line.cells.len(), shape.columns().len(), "{shape:?}");
                }
            }
        }
    }

    #[test]
    fn what_is_in_a_network_with_a_bad_name_is_marked() {
        let t = Lang::En.t();
        let mark = |mut event| {
            let place = Place {
                listed: Some("203.0.113.0/24".into()),
                ..Place::default()
            };
            let (view, sums) = match &mut event {
                Event::ConnectionRows { rows, .. } => {
                    rows[0].place = Some(place);
                    (View::Connections, None)
                }
                Event::TrafficRows { rows, .. } => {
                    rows[0].place = Some(place);
                    (View::Packets, Some(Traffic::Conversations))
                }
                _ => return None,
            };
            let shape = Shape {
                view,
                nested: false,
                measured: true,
                placed: false,
                by: By::Connection,
                sums,
            };
            let lines = page(event, shape, Lang::En, 0).unwrap().lines;
            let marked = |line: &Line| {
                let cell = line
                    .cells
                    .iter()
                    .find(|cell| cell.mark == Some(t.listed_mark));
                cell.and_then(|cell| cell.help) == Some(t.listed_mark_help)
            };
            Some(lines.iter().map(marked).collect::<Vec<_>>())
        };
        let marks: Vec<_> = crate::fake::canonical()
            .into_iter()
            .filter_map(mark)
            .collect();
        assert!(marks.len() > 1);
        for marks in marks {
            assert!(marks[0] && !marks[1..].contains(&true), "{marks:?}");
        }
    }
}
