//! The rows of each view.

use serde::{Deserialize, Serialize};

/// The PID alone does not identify: Windows reuses them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProcessKey {
    pub pid: u32,
    pub started_ms: u64,
}

/// `svchost.exe` says nothing about who it is: its services do.
pub fn goes_by_services(name: &str, services: &[String]) -> bool {
    name.eq_ignore_ascii_case("svchost.exe") && !services.is_empty()
}

/// By the name in its account. Every service goes in the same file: blocking one is blocking all.
pub fn can_be_cut(name: &str) -> bool {
    !name.to_lowercase().contains("svchost.exe")
}

/// Windows leans on it: without the network, signing in, sharing files or updating may fail.
pub fn is_vital(name: &str) -> bool {
    const VITAL: [&str; 7] = [
        "system",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
    ];
    VITAL.iter().any(|vital| name.eq_ignore_ascii_case(vital))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessRow {
    pub key: ProcessKey,
    pub depth: u16,
    pub name: String,
    pub path: Option<String>,
    pub user: Option<String>,
    pub services: Vec<String>,
    pub signature: Signature,
    pub state: RowState,
    pub down_rate: Option<u64>,
    pub up_rate: Option<u64>,
    pub down_bytes: Option<u64>,
    pub up_bytes: Option<u64>,
    pub connections: u32,
    pub ports: u32,
    /// Download and upload added together, one sample per second.
    pub spark: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectionRow {
    pub id: u64,
    pub process: Option<ProcessKey>,
    pub process_name: Option<String>,
    pub path: Option<String>,
    pub services: Vec<String>,
    pub proto: Proto,
    pub local: Endpoint,
    pub remote: Endpoint,
    pub place: Option<Place>,
    pub host: Option<Host>,
    pub tcp_state: Option<TcpState>,
    pub state: RowState,
    pub scope: Scope,
    /// `None`: it was already open and Windows does not say since when.
    pub since_ms: Option<u64>,
    pub down_bytes: Option<u64>,
    pub up_bytes: Option<u64>,
    pub rtt_us: Option<u32>,
    pub retransmits: Option<u32>,
}

/// Year and month.
pub type Month = (u32, u32);

/// Where an address is and whose it is, as far as is known.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    pub country: Option<Country>,
    pub owner: Option<String>,
    /// The network it is in, like `203.0.113.0/24`, if it has a bad name.
    pub listed: Option<String>,
}

/// The list of the networks with a bad name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedStatus {
    /// When the one here was brought. `None`: they are not marked.
    pub since_ms: Option<u64>,
    pub downloading: bool,
    /// What went wrong the last time.
    pub problem: Option<String>,
    /// It was that an administrator brought it, and only one can take it away.
    pub protected: bool,
}

/// Its name in each language.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Country {
    /// Its two letters. Before 0.2.36 they were not kept.
    #[serde(default)]
    pub code: String,
    pub es: String,
    pub en: String,
}

impl Country {
    pub fn name(&self, spanish: bool) -> &str {
        match spanish {
            true => &self.es,
            false => &self.en,
        }
    }
}

/// A port of a program, however many addresses it listens on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortRow {
    pub process: Option<ProcessKey>,
    pub process_name: Option<String>,
    pub path: Option<String>,
    pub services: Vec<String>,
    pub proto: Proto,
    pub addresses: Vec<String>,
    pub port: u16,
    pub exposure: Exposure,
    pub state: RowState,
}

/// An application, in the last 30 days.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageRow {
    pub name: String,
    pub path: Option<String>,
    /// `None`: today has not been measured.
    pub today: Option<u64>,
    /// Download plus upload.
    pub total: u64,
    pub down_bytes: u64,
    pub up_bytes: u64,
    pub quota: Option<Quota>,
    /// It is not being counted: the rest is what there was before.
    pub ignored: bool,
}

/// Where the other end of a connection was.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Land {
    Country(Country),
    /// In the network of this machine.
    Local,
    /// It was not known then, or not kept.
    Unknown,
}

/// What has gone between a program and a place.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryRow {
    /// `None`: not known, or it is added up.
    pub name: Option<String>,
    pub path: Option<String>,
    /// The domain or, without it, the address. `None`: it is added up. Empty: the rest of a day
    /// with too many.
    pub host: Option<String>,
    /// `None`: it is not added up by country.
    pub land: Option<Land>,
    pub port: Option<u16>,
    /// The port is this machine's: the others came to it.
    pub inbound: bool,
    pub proto: Option<Proto>,
    pub connections: u32,
    pub down_bytes: u64,
    pub up_bytes: u64,
    /// The last time, like `first_day`, and its hour.
    pub last_day: u32,
    pub last_hour: u8,
}

impl UsageRow {
    /// What counts for its quota.
    pub fn against(&self, quota: Quota) -> Option<u64> {
        match quota.period {
            Period::Day => self.today,
            Period::Month => Some(self.total),
        }
    }
}

/// How much an application may use, download plus upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quota {
    pub bytes: u64,
    pub period: Period,
    /// On reaching it, besides telling, the firewall blocks it if it is on.
    pub block: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Period {
    Day,
    /// The last 30 days.
    Month,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FirewallRow {
    pub path: String,
    pub name: String,
    pub status: AppStatus,
    /// When `Temporary` ends.
    pub until_ms: Option<u64>,
    /// One of the user's own rules in force names it, and goes over the status.
    pub ruled: bool,
    pub hours: Option<Hours>,
    /// Its last blocked attempt. `None`: none since Ackwatch was opened.
    pub remote: Option<Endpoint>,
    pub last_ms: Option<u64>,
    pub attempts: u64,
    pub signature: Signature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppStatus {
    Pending,
    Allowed,
    Blocked,
    /// Allowed, but its quota has run out.
    OverQuota,
    /// Allowed, but not at this time.
    OffHours,
    /// Allowed for a while, whatever was decided.
    Temporary,
}

/// When a program stays blocked even if it is allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hours {
    /// From Monday to Sunday: those on which it starts.
    pub days: [bool; 7],
    /// In minutes since midnight.
    pub from: u16,
    /// If it is not after `from`, it is on the next day.
    pub to: u16,
}

impl Hours {
    pub fn valid(&self) -> bool {
        self.days.contains(&true) && self.from.max(self.to) < 24 * 60
    }

    /// `day` counts from Monday, which is 0.
    pub fn covers(&self, day: usize, minute: u16) -> bool {
        let (today, yesterday) = (self.days[day], self.days[(day + 6) % 7]);
        match self.from < self.to {
            true => today && (self.from..self.to).contains(&minute),
            false => today && minute >= self.from || yesterday && minute < self.to,
        }
    }
}

/// The domain name behind a remote address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Host {
    pub name: String,
    /// It comes from the memory of the whole machine: another program may have asked for it,
    /// and several names can share an address.
    pub guess: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Endpoint {
    pub ip: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub status: SignatureStatus,
    pub signer: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    Pending,
    Valid,
    Unsigned,
    Invalid,
    Unknown,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RowState {
    #[default]
    Normal,
    New,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    Tcp,
    Udp,
}

/// Where a connection leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reach {
    Internet,
    /// The local network.
    Lan,
    /// It never leaves the machine.
    Machine,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Network,
    Tunnel,
    /// The VPN's own connection: what goes through the tunnel, again.
    Carrier,
    Loopback,
}

/// Who can reach a port, as far as the firewall of Windows goes. Their names are sorted like this:
/// first those that can be reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    /// It lets it through.
    Exposed,
    /// It is off.
    ExposedFirewallOff,
    /// It lets it through from some addresses only.
    ExposedToSome,
    /// It listens on the network, and there is no telling what the firewall does.
    ExposedUnknown,
    /// It blocks it.
    Filtered,
    /// It only accepts connections from this machine.
    Local,
}

impl Exposure {
    /// Or, at least, it may be.
    pub fn reachable(self) -> bool {
        !matches!(self, Self::Filtered | Self::Local)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpState {
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    Closed,
}
