//! How this machine reaches the network: adapters, proxies and ports.

use serde::{Deserialize, Serialize};

use crate::ProcessKey;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NetworkStatus {
    /// The active ones. `None`: not known yet.
    pub adapters: Option<Vec<AdapterRow>>,
    /// Everything that is configured, wherever it is.
    pub proxies: Option<Vec<ProxySetting>>,
    pub lookup: Option<ProxyLookup>,
    pub scan: Option<ProxyScan>,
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
