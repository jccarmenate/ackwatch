//! Commands and events between the engine and the interface.
//!
//! What is not known travels as `null`, never as 0. The `_rate` fields are bytes per second.

mod alerts;
mod network;
mod packets;
mod rows;

use serde::{Deserialize, Serialize};

pub use alerts::*;
pub use network::*;
pub use packets::*;
pub use rows::*;

pub const PROTOCOL_VERSION: u32 = 34;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    Hello {
        protocol: u32,
    },
    CaptureStatus,
    Capture(CaptureCommand),
    /// What a packet says, and its bytes.
    Packet {
        id: u64,
    },
    /// The packets of a query over time. It ignores `sort`, `offset` and `limit`.
    Timeline(Query),
    /// The next of the packets of a query that this other search finds, after the one with this
    /// `id`. Past the last one, or without `after`, the first. It ignores `sort`, `offset` and
    /// `limit`.
    Next {
        query: Query,
        mark: String,
        after: Option<u64>,
    },
    /// What each side said, put back together.
    Conversation {
        id: u32,
    },
    /// Saves every packet, in pcapng. It answers `Exported` or, if it takes long, `Saving`.
    SaveCapture {
        path: String,
    },
    /// What came of the last `SaveCapture` that answered `Saving`. It answers like it.
    CaptureSaved,
    MonitorStatus,
    Query(Query),
    ProcessDetail {
        process: ProcessKey,
    },
    /// Everything matching the query, as text: ignores `offset` and `limit`. Whoever asks writes the
    /// file, because the engine may have more permissions than them.
    ExportCsv {
        query: Query,
        /// The one of the exporter's region: with another, Excel opens it in a single column.
        separator: char,
    },
    Network,
    /// Which proxy Windows would use for it. The answer comes in `Network`: finding out may
    /// require downloading the instructions.
    ProxyFor {
        url: String,
    },
    /// Asks each program listening on this machine whether it is a proxy. Same.
    FindProxies,
    /// Looks for where the connection fails. Same.
    CheckNetwork,
    /// Measures the way to an address, until `StopTrace` or another one. Same.
    Trace {
        target: String,
    },
    StopTrace,
    /// Looks for the Wi-Fi networks around. Same.
    FindWifi,
    PortCheck {
        port: u16,
    },
    /// Cuts it, by its number in `ConnectionRow`. Its program may open another one.
    CloseConnection {
        id: u64,
    },
    FirewallStatus,
    Firewall(FirewallCommand),
    /// It also puts in force the quotas that have run out: whoever wants them kept asks often.
    QuotaStatus,
    /// Without `quota`, it is removed. Both answer like `QuotaStatus`.
    SetQuota {
        name: String,
        quota: Option<Quota>,
    },
    /// Its notice has been read.
    QuotaSeen {
        name: String,
    },
    /// Whether its usage is left out, like that of a VPN: the traffic of the others goes inside.
    /// It answers like `QuotaStatus`.
    Ignore {
        name: String,
        on: bool,
    },
    /// Whether what happens from now on goes into the history. It also answers like `QuotaStatus`.
    KeepHistory {
        on: bool,
    },
    /// Deletes all of it. The same.
    ClearHistory,
    AlertStatus,
    /// It answers like `AlertStatus`.
    Alerts(AlertCommand),
    /// Whether there are lists with the place of each address.
    Places,
    /// Downloads the newest ones. It answers like `Places`, before it ends.
    UpdatePlaces,
    /// Whether the networks with a bad name are marked. Their list is brought now and then once a
    /// day, or removed. It answers like `Places`, before it ends.
    KeepListed {
        on: bool,
    },
}

/// They answer with the resulting state, or with an error and everything as it was.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum FirewallCommand {
    Enable,
    Disable,
    Decide {
        path: String,
        decision: Decision,
    },
    /// Not to notify for a while.
    Later {
        path: String,
    },
    /// Whatever was decided about it, which it goes back to afterwards.
    AllowFor {
        path: String,
        minutes: u32,
    },
    /// For every program with this file name. Without `hours`, they are removed.
    Hours {
        name: String,
        hours: Option<Hours>,
    },
    /// As if it had never been answered.
    Forget {
        path: String,
    },
    /// Decides several at once, by their paths. Those already decided stay as they are.
    Import {
        allow: Vec<String>,
        block: Vec<String>,
    },
    /// One of the Windows rules.
    Windows {
        id: String,
        on: bool,
    },
    /// The user's own rules, all of them, in order: the first one that fits decides.
    Rules {
        rules: Vec<CustomRule>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Query {
    pub view: View,
    pub filter: String,
    pub sort: Option<Sort>,
    /// Limits connections and ports to one process.
    pub process: Option<ProcessKey>,
    /// Among the processes, only those that use the network, and their parents.
    pub active: bool,
    /// Among the connections, only those that lead there.
    pub reach: Option<Reach>,
    /// Among the alerts, only these.
    pub severity: Option<Severity>,
    /// Of the history, which part. Without it, today's.
    pub past: Option<Past>,
    /// Of the packets, which ones, or how they add up. Without it, all of them, one by one.
    pub traffic: Option<Traffic>,
    /// Searches that leave nothing out: each packet says the first of them it matches. Empty ones
    /// match nothing.
    pub marks: Vec<String>,
    /// Countries are looked for and sorted by their name in Spanish, and not in English.
    pub spanish: bool,
    pub offset: u32,
    pub limit: u32,
}

/// A stretch of the history, and what makes a row of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Past {
    /// How many, up to 364.
    pub days: u32,
    /// How many days ago it ends.
    pub back: u32,
    pub by: By,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum By {
    /// The same program to the same port of the same place.
    Connection,
    Application,
    Destination,
    Country,
}

/// All but the first one are answered with `Event::TrafficRows`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Traffic {
    /// Only the packets of this one.
    Conversation(u32),
    Conversations,
    Applications,
    Protocols,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Sort {
    pub column: Column,
    pub desc: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum View {
    Processes,
    Connections,
    Ports,
    /// Always as they arrived: they are not sorted.
    Packets,
    /// What each application has used, also those that are not running.
    Usage,
    /// Who connected to where, also what is no longer open.
    History,
    Firewall,
    /// It has no rows: it is asked for with `Command::Network`.
    Network,
    /// What was not as usual in the last 30 days.
    Alerts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Column {
    Name,
    Pid,
    User,
    Signature,
    DownRate,
    UpRate,
    /// Download plus upload in the last minute.
    Recent,
    DownBytes,
    UpBytes,
    Connections,
    Ports,
    Proto,
    Local,
    Remote,
    Host,
    State,
    Age,
    Rtt,
    Retransmits,
    Address,
    Port,
    Country,
    /// Whose the address is.
    Owner,
    /// Whether its network has a bad name.
    Listed,
    Exposure,
    Status,
    Hours,
    Attempts,
    LastSeen,
    Path,
    /// Download plus upload.
    Today,
    /// The same, in the last 30 days.
    Total,
    Quota,
    Time,
    Direction,
    Source,
    Destination,
    Bytes,
    Info,
    Packets,
    Duration,
    /// What an alert is about.
    Alert,
    Severity,
    Issue,
    /// Packets repeated, or with a gap before.
    Losses,
}

// u64 values travel as JSON numbers: exact as long as they do not exceed 2^53.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "evt", rename_all = "snake_case")]
pub enum Event {
    Welcome {
        protocol: u32,
        engine_version: String,
    },
    Capture(CaptureStatus),
    PacketRows {
        total: u32,
        offset: u32,
        rows: Vec<PacketRow>,
    },
    Packet {
        id: u64,
        data: Vec<u8>,
        /// From the outermost one.
        layers: Vec<PacketLayer>,
    },
    TrafficRows {
        total: u32,
        offset: u32,
        rows: Vec<TrafficRow>,
    },
    Timeline {
        /// Since the first packet of the capture.
        start_us: u64,
        /// How long each moment lasts. Never zero.
        step_us: u64,
        /// One after another, those with nothing too. Empty if no packet matches.
        moments: Vec<Moment>,
    },
    Next {
        /// Its place in the list. `None`: there is not one.
        row: Option<u32>,
    },
    Conversation {
        parts: Vec<TalkPart>,
        sealed: Option<Sealed>,
        /// It is longer than what is given.
        more: bool,
    },
    MonitorStatus {
        level: Level,
        reason: Option<BasicReason>,
        lost_events: u64,
        /// What had been saved could not be understood: usage, quotas and what is left out start again.
        usage_damaged: bool,
        /// What goes through the physical adapters: also known without administrator.
        down_rate: Option<u64>,
        up_rate: Option<u64>,
        /// Download and upload in the last minute, one sample per second, oldest first.
        minute: Vec<(u32, u32)>,
        /// The application using the network the most now. `None`: none, or not measured.
        top: Option<TopProcess>,
        tunnel: bool,
        processes: u32,
        connections: u32,
        ports: u32,
    },
    ProcessRows {
        total: u32,
        offset: u32,
        rows: Vec<ProcessRow>,
    },
    ConnectionRows {
        total: u32,
        offset: u32,
        rows: Vec<ConnectionRow>,
    },
    PortRows {
        total: u32,
        offset: u32,
        rows: Vec<PortRow>,
    },
    UsageRows {
        total: u32,
        offset: u32,
        rows: Vec<UsageRow>,
    },
    HistoryRows {
        total: u32,
        offset: u32,
        rows: Vec<HistoryRow>,
        /// Received and sent by everything that matches: by hour if it is one day, by day up to
        /// 31, and by week beyond that.
        bars: Vec<(u64, u64)>,
        /// The first day it covers, counted from 1 January 1601.
        first_day: u32,
        /// It is still being read: there will be more.
        loading: bool,
        /// What happens now is being kept.
        keeping: bool,
    },
    FirewallRows {
        total: u32,
        offset: u32,
        rows: Vec<FirewallRow>,
    },
    Firewall(Box<FirewallStatus>),
    QuotaStatus {
        /// There are quotas and traffic is measured: closing the program would stop counting.
        watching: bool,
        notice: Option<QuotaNotice>,
    },
    Alerts(Box<AlertStatus>),
    AlertRows {
        total: u32,
        offset: u32,
        rows: Vec<Alert>,
    },
    Network(Box<NetworkStatus>),
    PortCheck {
        port: u16,
        tcp: PortUse,
        udp: PortUse,
        /// Web addresses on this port that Windows reserves (HTTP.sys).
        reserved: Vec<String>,
    },
    ProcessDetail {
        process: Box<ProcessRow>,
        command_line: Option<String>,
        loopback_bytes: Option<u64>,
        /// One sample per second, oldest first.
        down: Vec<u32>,
        up: Vec<u32>,
    },
    Places {
        /// Of the lists in use. `None`: there are none.
        month: Option<Month>,
        downloading: bool,
        /// Why the last ones could not be downloaded or read.
        problem: Option<String>,
        listed: ListedStatus,
    },
    ConnectionClosed,
    /// It goes on.
    Saving,
    Exported {
        rows: u32,
    },
    Csv {
        text: String,
        rows: u32,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

/// Received and sent, added up. It stays at the most: a damaged file may say any amount.
pub fn plus(one: (u64, u64), other: (u64, u64)) -> (u64, u64) {
    (one.0.saturating_add(other.0), one.1.saturating_add(other.1))
}

/// Year, month and day of one counted from 1 January 1601.
pub fn date(day: u32) -> (u32, u32, u32) {
    // From 1 March of year 0: that way the leap day is the last one of its year.
    let day = day + 584_694;
    let (era, day) = (day / 146_097, day % 146_097);
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let (month, next) = match month {
        0..10 => (month + 3, 0),
        _ => (month - 9, 1),
    };
    (era * 400 + year + next, month, day)
}

/// What can be done with a program that wants to connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Block,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FirewallStatus {
    pub on: bool,
    /// It can be changed: being administrator is required.
    pub available: bool,
    /// simplewall has filters in place: a program needs permission in both.
    pub simplewall: bool,
    pub windows: Vec<WindowsRule>,
    pub rules: Vec<CustomRule>,
    /// Which of those are on but do nothing now: out of their hours, or what they name has not
    /// been seen.
    pub idle: Vec<u32>,
    /// Programs without a decision.
    pub waiting: u32,
    pub notice: Option<Notice>,
    pub problem: Option<FirewallProblem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsRule {
    pub id: String,
    pub on: bool,
}

/// A rule for whatever it describes. What is left empty does not matter; of each list that is
/// written, one entry has to fit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRule {
    pub name: String,
    pub on: bool,
    pub decision: Decision,
    /// `None`: both ways.
    pub inbound: Option<bool>,
    pub proto: Option<Proto>,
    /// Never `Machine`: what stays inside is not touched.
    pub reach: Option<Reach>,
    /// File names or paths, with `*` and `?`.
    pub programs: Vec<String>,
    /// Addresses, ranges (`10.0.0.0/8`, `10.0.0.1-10.0.0.9`) and sites (`example.com`).
    pub remote: Vec<String>,
    /// `443` or `8000-8100`.
    pub remote_ports: Vec<String>,
    pub local_ports: Vec<String>,
    /// Names of adapters, or addresses of this machine.
    pub through: Vec<String>,
    /// Windows accounts; `NT SERVICE\name` for a service.
    pub users: Vec<String>,
    /// Outside them, it is as if it were off.
    pub hours: Option<Hours>,
}

/// What does not work even though the firewall stays as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallProblem {
    /// What was saved could not be read.
    Damaged,
    /// The filters could not be put in place.
    Filters,
    /// It blocks, but it is not known what.
    Watch,
    /// It will not start with Windows.
    Autostart,
}

/// A blocked program waiting for an answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Notice {
    pub path: String,
    pub name: String,
    pub signature: Signature,
    pub remote: Endpoint,
    pub place: Option<Place>,
    /// Another with its name was known, from another folder.
    pub moved: bool,
    /// `None`: neither TCP nor UDP, like a ping.
    pub proto: Option<Proto>,
    pub inbound: bool,
    /// How many are waiting behind it.
    pub more: u32,
}

/// An application that has reached its quota.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaNotice {
    pub name: String,
    pub used: u64,
    pub quota: Quota,
    /// The firewall is blocking it for this.
    pub blocked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopProcess {
    pub name: String,
    /// Download plus upload.
    pub rate: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Full,
    /// Without ETW: processes, connections and ports, but no bytes.
    Basic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BasicReason {
    NotElevated,
    AlreadyRunning,
    EtwFailed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    ProtocolMismatch,
    NotFound,
    BadFormat,
    Truncated,
    Io,
    /// The monitor is not running.
    Unavailable,
    /// Whoever asks may not.
    Refused,
    /// The table has nothing like what is searched for, which is in the message: `country:`.
    NoField,
    /// What is searched for cannot be understood. It is in the message: `pid:abc`.
    BadValue,
}
