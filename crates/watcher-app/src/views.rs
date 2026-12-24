//! Which columns each view has and what goes in each cell.

use watcher_protocol::{
    AppStatus, Column, ConnectionRow, Endpoint, Event, Exposure, FirewallRow, PortRow, ProcessKey,
    ProcessRow, RowState, Scope, Signature, SignatureStatus, TcpState, View,
};

use crate::{
    format::{UNKNOWN, age, bytes, number, rate},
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
    pub text: String,
    pub tone: Tone,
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

pub struct Line {
    pub id: String,
    pub process: Option<ProcessKey>,
    pub state: RowState,
    pub cells: Vec<Cell>,
}

pub struct Page {
    pub total: usize,
    pub offset: usize,
    pub lines: Vec<Line>,
}

pub struct ColumnDef {
    /// Without it, it cannot be sorted.
    pub id: Option<Column>,
    pub label: fn(&'static Texts) -> &'static str,
    pub width: f32,
    pub end: bool,
}

const fn column(
    id: Option<Column>,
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
    column(Some(Column::Name), |t| t.name, 240.0, false),
    column(Some(Column::Pid), |t| t.pid, 64.0, true),
    column(Some(Column::DownRate), |t| t.down_rate, 90.0, true),
    column(Some(Column::UpRate), |t| t.up_rate, 90.0, true),
    column(None, |t| t.spark, 100.0, false),
    column(Some(Column::DownBytes), |t| t.down_bytes, 84.0, true),
    column(Some(Column::UpBytes), |t| t.up_bytes, 84.0, true),
    column(Some(Column::Connections), |t| t.connections, 90.0, true),
    column(Some(Column::Ports), |t| t.ports, 70.0, true),
    column(Some(Column::Signature), |t| t.signature, 200.0, false),
    column(Some(Column::User), |t| t.user, 150.0, false),
];

static CONNECTIONS: [ColumnDef; 11] = [
    column(Some(Column::Name), |t| t.process, 160.0, false),
    column(Some(Column::Proto), |t| t.proto, 72.0, false),
    column(Some(Column::Local), |t| t.local, 190.0, false),
    column(Some(Column::Remote), |t| t.remote, 170.0, false),
    column(Some(Column::Host), |t| t.host, 200.0, false),
    column(Some(Column::State), |t| t.state, 110.0, false),
    column(Some(Column::DownBytes), |t| t.down_bytes, 80.0, true),
    column(Some(Column::UpBytes), |t| t.up_bytes, 80.0, true),
    column(Some(Column::Rtt), |t| t.rtt, 60.0, true),
    column(Some(Column::Retransmits), |t| t.retransmits, 76.0, true),
    column(Some(Column::Age), |t| t.age, 82.0, true),
];

static PORTS: [ColumnDef; 6] = [
    column(Some(Column::Port), |t| t.port, 110.0, false),
    column(Some(Column::Proto), |t| t.proto, 90.0, false),
    column(Some(Column::Address), |t| t.address, 260.0, false),
    column(Some(Column::Exposure), |t| t.exposure, 160.0, false),
    column(Some(Column::Name), |t| t.process, 260.0, false),
    column(Some(Column::Pid), |t| t.pid, 80.0, true),
];

static FIREWALL: [ColumnDef; 7] = [
    column(Some(Column::Name), |t| t.program, 200.0, false),
    column(Some(Column::Status), |t| t.state, 110.0, false),
    column(Some(Column::Remote), |t| t.remote, 220.0, false),
    column(Some(Column::Attempts), |t| t.attempts, 90.0, true),
    column(Some(Column::LastSeen), |t| t.last_seen, 110.0, true),
    column(Some(Column::Signature), |t| t.signature, 220.0, false),
    column(Some(Column::Path), |t| t.path, 400.0, false),
];

/// Inside a process's detail (`nested`) the columns that say which one it is are not needed.
pub fn columns(view: View, nested: bool) -> &'static [ColumnDef] {
    match (view, nested) {
        (View::Processes, _) => &PROCESSES,
        (View::Connections, false) => &CONNECTIONS,
        (View::Connections, true) => &CONNECTIONS[1..],
        (View::Ports, false) => &PORTS,
        (View::Ports, true) => &PORTS[..4],
        (View::Firewall, _) => &FIREWALL,
        (View::Network, _) => &[],
    }
}

/// The column that takes the leftover width.
pub fn growing(view: View, nested: bool) -> usize {
    match (view, nested) {
        (View::Connections, false) => 4,
        (View::Connections, true) => 3,
        (View::Ports, false) => 4,
        (View::Firewall, _) => 6,
        _ => 0,
    }
}

/// `None` if they are not rows.
pub fn page(event: Event, nested: bool, lang: Lang, now_ms: u64) -> Option<Page> {
    let (total, offset, lines) = match event {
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
            let line = |row| connection(row, nested, lang, now_ms);
            (total, offset, lines(rows, line))
        }
        Event::PortRows {
            total,
            offset,
            rows,
        } => (total, offset, lines(rows, |row| port(row, nested, lang))),
        Event::FirewallRows {
            total,
            offset,
            rows,
        } => (total, offset, lines(rows, |row| app(row, lang, now_ms))),
        _ => return None,
    };
    Some(Page {
        total: total as usize,
        offset: offset as usize,
        lines,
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
        state: row.state,
        cells: vec![
            Cell {
                indent: f32::from(row.depth) * 14.0,
                ..name(Some(row.name), &row.services)
            },
            row.key.pid.to_string().into(),
            speed(row.down_rate, Tone::Down),
            speed(row.up_rate, Tone::Up),
            Cell {
                spark: Some(row.spark),
                ..Cell::default()
            },
            bytes(row.down_bytes, lang).into(),
            bytes(row.up_bytes, lang).into(),
            row.connections.to_string().into(),
            row.ports.to_string().into(),
            signature(&row.signature, lang).into(),
            row.user.unwrap_or(UNKNOWN.into()).into(),
        ],
    }
}

/// `svchost.exe` says nothing: its services do.
fn name(name: Option<String>, services: &[String]) -> Cell {
    Cell {
        note: services.join(", "),
        ..name.unwrap_or(UNKNOWN.into()).into()
    }
}

fn connection(row: ConnectionRow, nested: bool, lang: Lang, now_ms: u64) -> Line {
    let t = lang.t();
    let (mark, help) = match row.scope {
        Scope::Network => (None, None),
        Scope::Tunnel => (Some(t.scope_tunnel), Some(t.scope_tunnel_help)),
        Scope::Loopback => (Some(t.scope_loopback), Some(t.scope_loopback_help)),
    };
    let rtt = |us: u32| format!("{} ms", number(f64::from(us) / 1_000.0, 0, lang));
    let mut cells = vec![
        name(row.process_name, &row.services),
        format!("{:?}", row.proto).to_uppercase().into(),
        Cell {
            mark,
            help,
            ..endpoint(&row.local).into()
        },
        endpoint(&row.remote).into(),
        row.host.map_or(UNKNOWN.into(), |host| Cell {
            tone: if host.guess {
                Tone::Quiet
            } else {
                Tone::Normal
            },
            help: host.guess.then_some(t.host_guess_help),
            ..host.name.into()
        }),
        row.tcp_state.map_or(UNKNOWN.into(), netstat).into(),
        bytes(row.down_bytes, lang).into(),
        bytes(row.up_bytes, lang).into(),
        row.rtt_us.map_or(UNKNOWN.into(), rtt).into(),
        row.retransmits
            .map_or(UNKNOWN.into(), |count| count.to_string())
            .into(),
        row.since_ms
            .map_or(UNKNOWN.into(), |since| age(since, now_ms))
            .into(),
    ];
    if nested {
        cells.remove(0);
    }
    Line {
        id: row.id.to_string(),
        process: row.process,
        state: row.state,
        cells,
    }
}

fn port(row: PortRow, nested: bool, lang: Lang) -> Line {
    let t = lang.t();
    let exposure = match row.exposure {
        Exposure::Local => t.exposure_local.into(),
        Exposure::Exposed => Cell {
            help: Some(t.exposure_exposed_help),
            ..t.exposure_exposed.into()
        },
    };
    let owner = key_id(row.process);
    let mut cells = vec![
        row.port.to_string().into(),
        format!("{:?}", row.proto).to_uppercase().into(),
        row.addresses.join(", ").into(),
        exposure,
        name(row.process_name, &row.services),
        row.process
            .map_or(UNKNOWN.into(), |key| key.pid.to_string())
            .into(),
    ];
    if nested {
        cells.truncate(4);
    }
    Line {
        id: format!(
            "{:?},{},{},{owner}",
            row.proto,
            row.addresses.join(","),
            row.port
        ),
        process: row.process,
        state: row.state,
        cells,
    }
}

fn app(row: FirewallRow, lang: Lang, now_ms: u64) -> Line {
    let t = lang.t();
    let status = match row.status {
        AppStatus::Pending => t.pending,
        AppStatus::Allowed => t.allowed,
        AppStatus::Blocked => t.blocked,
    };
    let remote = row.remote.as_ref();
    let last = row.last_ms.map(|last| age(last, now_ms));
    Line {
        cells: vec![
            row.name.into(),
            status.into(),
            remote.map_or(UNKNOWN.into(), endpoint).into(),
            row.attempts.to_string().into(),
            last.unwrap_or(UNKNOWN.into()).into(),
            signature(&row.signature, lang).into(),
            row.path.clone().into(),
        ],
        id: row.path,
        process: None,
        state: RowState::Normal,
    }
}

pub fn endpoint(end: &Endpoint) -> String {
    if end.ip.contains(':') {
        format!("[{}]:{}", end.ip, end.port)
    } else {
        format!("{}:{}", end.ip, end.port)
    }
}

/// As `netstat` writes it, untranslated: that is what people search for.
fn netstat(state: TcpState) -> String {
    let mut text = String::new();
    for letter in format!("{state:?}").chars() {
        if letter.is_ascii_uppercase() && !text.is_empty() {
            text.push('_');
        }
        text.push(letter.to_ascii_uppercase());
    }
    text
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
