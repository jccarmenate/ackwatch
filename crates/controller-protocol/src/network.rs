//! How this machine reaches the network: adapters, proxies and ports.

use serde::{Deserialize, Serialize};

use crate::{Place, ProcessKey};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NetworkStatus {
    /// The active ones. `None`: not known yet.
    pub adapters: Option<Vec<AdapterRow>>,
    /// Everything that is configured, wherever it is.
    pub proxies: Option<Vec<ProxySetting>>,
    pub lookup: Option<ProxyLookup>,
    pub scan: Option<ProxyScan>,
    pub check: Option<Check>,
    pub route: Option<Trace>,
    pub nearby: Option<Nearby>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdapterRow {
    pub name: String,
    pub description: String,
    pub tunnel: bool,
    /// What goes out to the Internet leaves through this one.
    pub default_route: bool,
    pub addresses: Vec<String>,
    pub gateways: Vec<String>,
    pub dns: Vec<String>,
    pub wifi: Option<Wifi>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Wifi {
    /// From 0 to 100.
    pub signal: u8,
    /// Of its channel.
    pub mhz: u32,
    pub down_kbps: u32,
    pub up_kbps: u32,
}

/// The Wi-Fi networks that reach this machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Nearby {
    Looking,
    /// Windows wants permission to use the location.
    Refused,
    Failed,
    /// The channel of each one, in MHz. Their names stay out.
    Found(Vec<u32>),
}

/// Where it fails: the way to the Internet, up to the first thing that does not work.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub done: bool,
    pub steps: Vec<CheckStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckStep {
    pub link: CheckLink,
    pub outcome: Outcome,
    /// The adapter, its address, the router, the VPN, the DNS servers or the proxy.
    pub detail: String,
}

/// In the order they are gone through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckLink {
    Adapter,
    Address,
    Router,
    Internet,
    Dns,
    /// The page where a hotel's network, for example, asks to sign in.
    Portal,
    Proxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Fine,
    Failed,
    /// Something in this machine does not let it out.
    Blocked,
}

/// The way to an address, measured again and again.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Trace {
    /// As it was written.
    pub target: String,
    /// `None`: it is being looked up or, if it no longer runs, there is none.
    pub address: Option<String>,
    pub running: bool,
    /// Ping does not get out: only the destination is measured, by connecting to its port 443.
    pub by_port: bool,
    /// And that does not get out either: something in this machine stops it.
    pub blocked: bool,
    pub hops: Vec<Hop>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Hop {
    /// `None`: it has not answered.
    pub address: Option<String>,
    pub name: Option<String>,
    pub place: Option<Place>,
    pub sent: u32,
    pub lost: u32,
    /// In microseconds.
    pub last_us: Option<u32>,
    pub mean_us: Option<u32>,
    pub worst_us: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySetting {
    pub origin: ProxyOrigin,
    pub kind: ProxyKind,
    /// Without passwords.
    pub value: String,
}

/// Who configured it, and so who obeys it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyOrigin {
    /// The user's, in Windows Settings (WinINet).
    User,
    /// The machine's, for services (WinHTTP).
    Machine,
    /// Variables such as `HTTPS_PROXY`.
    Environment,
    ChromePolicy,
    EdgePolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyKind {
    Server,
    /// What does not go through it.
    Exceptions,
    /// An address with the instructions (PAC).
    Script,
    /// They are looked for on the network (WPAD).
    Detect,
    /// A browser's policy, as its documentation names it.
    Mode,
}

/// Which proxy Windows would use for an address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyLookup {
    pub url: String,
    /// `None`: still asking.
    pub answer: Option<ProxyAnswer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyAnswer {
    Direct,
    Through(Vec<String>),
    /// The address is not valid, or Windows could not tell.
    Failed,
}

/// The programs on this machine that answer as a proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyScan {
    pub done: bool,
    pub found: Vec<LocalProxy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalProxy {
    pub port: u16,
    pub process: Option<ProcessKey>,
    pub process_name: Option<String>,
    pub speaks: Vec<ProxyProtocol>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    Http,
    Socks5,
}

/// Whether a program could listen on a port, and if not, why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortUse {
    Free,
    /// By these programs. Empty: by one that is not known.
    Taken(Vec<String>),
    /// Nobody uses it, but Windows does not lend it: it is in an excluded range.
    Excluded,
}
