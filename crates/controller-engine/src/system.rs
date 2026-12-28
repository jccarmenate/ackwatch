//! What the engine needs from the system. `controller-win` implements it with Windows.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    path::Path,
    sync::Arc,
    time::Duration,
};

use controller_protocol::{
    BasicReason, CaptureMeans, Level, Proto, ProxyProtocol, ProxySetting, Signature, TcpState, Wifi,
};

use crate::{
    firewall::{Attempt, Presence, Rules},
    inbound::Inbound,
    journal::Archive,
    places::Maps,
    source::PacketSource,
    usage::Usage,
};

/// What the system reports as it happens.
#[derive(Debug, Clone, PartialEq)]
pub enum SourceEvent {
    /// `bytes` is 0 when a connection opens: it gives the owner before the first data.
    Traffic {
        proto: Proto,
        local: SocketAddr,
        remote: SocketAddr,
        pid: u32,
        received: bool,
        bytes: u32,
    },
    TcpClosed {
        local: SocketAddr,
        remote: SocketAddr,
    },
    /// A process learned the addresses of a name.
    Resolved {
        pid: u32,
        name: String,
        addresses: Vec<IpAddr>,
    },
    ProcessStarted(ProcessInfo),
    ProcessStopped {
        pid: u32,
        started_ms: u64,
    },
}

/// By adapter identifier.
pub type Counters = HashMap<u64, (u64, u64)>;
pub type EventSink = Arc<dyn Fn(SourceEvent) + Send + Sync>;
pub type Verifier = Arc<dyn Fn(&str) -> Signature + Send + Sync>;

/// How far the watch reaches and, if it is not complete, why.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Coverage {
    pub level: Level,
    pub reason: Option<BasicReason>,
}

/// Dropping it stops the watch.
pub trait SystemSource: Send {
    /// Starts reporting through `sink`, if it can.
    fn start(&mut self, sink: EventSink) -> Coverage;
    fn processes(&mut self) -> io::Result<Vec<ProcessInfo>>;
    fn sockets(&mut self) -> io::Result<Vec<Socket>>;
    fn adapters(&mut self) -> io::Result<Vec<Adapter>>;
    fn proxies(&mut self) -> io::Result<Vec<ProxySetting>>;
    /// What the firewall of Windows lets in.
    fn inbound(&mut self) -> io::Result<Inbound> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// The file with names and addresses that Windows looks at before asking anybody.
    fn hosts(&mut self) -> io::Result<String> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Bytes received and sent by each physical adapter since it started.
    fn counters(&mut self) -> io::Result<Counters>;
    /// Running services, by PID.
    fn services(&mut self) -> io::Result<HashMap<u32, Vec<String>>>;
    /// The names the machine remembers, by address.
    fn names(&mut self) -> io::Result<HashMap<IpAddr, String>>;
    /// One result per flow, in the same order.
    fn tcp_stats(&mut self, flows: &[(SocketAddr, SocketAddr)]) -> Vec<Option<TcpStats>>;
    /// `None`: it was reporting, and the system has ended it.
    fn lost_events(&self) -> Option<u64>;
    /// The number of the day, by the local time.
    fn day(&self) -> u32;
    /// The hour, by the same clock.
    fn hour(&self) -> u8;
    /// With nothing saved, empty.
    /// `InvalidData`: it was damaged and is no longer there.
    fn load_usage(&self) -> io::Result<Usage>;
    fn save_usage(&self, usage: &Usage) -> io::Result<()>;
    fn archive(&self) -> Arc<dyn Archive>;
    /// Checks a file's signature. It is slow: called from another thread.
    fn verifier(&self) -> Verifier;
    fn probe(&self) -> Arc<dyn Probe>;
    /// `None`: it has nowhere to get them from.
    fn maps(&self) -> Option<Arc<dyn Maps>> {
        None
    }
}

/// What is only asked when the user wants to know. All but the ports may take a while.
pub trait Probe: Send + Sync {
    /// The proxies Windows would use for an address. Empty: none.
    fn proxies_for(&self, url: &str) -> io::Result<Vec<String>>;
    /// What the program listening on this port of the machine answers to.
    fn speaks(&self, port: u16) -> Vec<ProxyProtocol>;
    /// Tries to listen on it, for a moment and only for this machine.
    fn listen(&self, proto: Proto, port: u16) -> io::Result<()>;
    /// The web addresses Windows reserves (HTTP.sys).
    fn reserved_urls(&self) -> Vec<String>;
    fn sockets(&self) -> io::Result<Vec<Socket>>;
    /// Cuts an open TCP connection. Windows only does it with IPv4, and for an administrator.
    fn close(&self, local: SocketAddrV4, remote: SocketAddrV4) -> io::Result<()>;
    /// The active ones, right now.
    fn adapters(&self) -> io::Result<Vec<Adapter>> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Whether that device is there, in the same network. Not by ping, which is often blocked.
    fn is_near(&self, _address: Ipv4Addr) -> bool {
        false
    }
    /// Connects and hangs up. `PermissionDenied`: this machine does not let it out.
    fn reach(&self, _address: SocketAddr) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// `fresh`: asking the servers, and not from memory.
    fn resolve(&self, _name: &str, _fresh: bool) -> io::Result<Vec<IpAddr>> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Whether the test page of Windows arrives as it is, through that proxy or without any.
    fn test_page(&self, _proxy: Option<&str>) -> io::Result<bool> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// A ping that may go through that many devices. `None`: nobody answers. It fails if it does
    /// not even leave.
    fn echo(&self, _to: Ipv4Addr, _ttl: u8) -> io::Result<Option<Echo>> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn name_of(&self, _address: IpAddr) -> Option<String> {
        None
    }
    /// The channel of each Wi-Fi network around, in MHz. `PermissionDenied`: it needs the location.
    fn nearby(&self) -> io::Result<Vec<u32>> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// How much is free in the disk of a folder.
    fn free_space(&self, _folder: &Path) -> io::Result<u64> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// What there is to capture packets with.
    fn can_capture(&self) -> CaptureMeans;
    /// Listens to everything that goes through an adapter, by its `id`.
    /// Only what `filter` lets through. If it is not understood, it fails with `InvalidInput`.
    fn capture(&self, adapter: &str, filter: &str) -> io::Result<Box<dyn PacketSource>>;
}

pub type AttemptSink = Arc<dyn Fn(Attempt) + Send + Sync>;

/// What is asked without holding the wall: it may take time.
pub struct WallTools {
    pub verifier: Verifier,
    pub presence: Box<dyn Fn(&str) -> Presence + Send>,
    /// Have Net Controller open with the machine, so it can notify.
    pub autostart: Box<dyn Fn(bool) -> io::Result<()> + Send>,
    /// Whether simplewall has filters in place.
    pub simplewall: Box<dyn Fn() -> bool + Send>,
}

/// The system filters. They stay in place when it is dropped and when the machine shuts down.
pub trait Wall: Send {
    /// Whether there is permission to change them.
    fn available(&self) -> bool;
    /// Rules for the system basics, and whether they come on by default.
    fn windows_rules(&self) -> &'static [(&'static str, bool)];
    /// Replaces the previous filters: either all or none.
    fn apply(&mut self, rules: &Rules) -> io::Result<()>;
    fn remove(&mut self) -> io::Result<()>;
    /// Reports each connection these filters block, until it is dropped.
    fn watch(&mut self, sink: AttemptSink) -> io::Result<()>;
    /// With nothing saved, the defaults.
    fn load(&self) -> io::Result<Rules>;
    fn save(&self, rules: &Rules) -> io::Result<()>;
    /// The day of the week, from Monday, and the minute of the day, by the local time.
    fn moment(&self) -> (usize, u16);
    /// Whether Windows knows that account.
    fn account(&self, name: &str) -> bool;
    fn tools(&self) -> WallTools;
}

/// A row of the system's connection tables.
#[derive(Debug, Clone, PartialEq)]
pub struct Socket {
    pub proto: Proto,
    pub local: SocketAddr,
    /// `None`: it waits for connections, or is UDP.
    pub remote: Option<SocketAddr>,
    pub state: Option<TcpState>,
    /// `None`: the system no longer knows whose it is, as in `TIME_WAIT`.
    pub pid: Option<u32>,
    /// When it opened, if the system says.
    pub opened_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Adapter {
    /// The one it is captured by.
    pub id: String,
    pub name: String,
    pub description: String,
    pub addresses: Vec<IpAddr>,
    pub gateways: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    /// Those of them that somebody set by hand, and the network did not give.
    pub own_dns: Vec<IpAddr>,
    pub tunnel: bool,
    /// A card of this machine, and not something a program made up.
    pub physical: bool,
    pub wifi: Option<Wifi>,
    /// The addresses with a way out of their own through it: a VPN gives one to its server, so
    /// that what it sends there does not go into the tunnel again.
    pub host_routes: Vec<IpAddr>,
    /// What goes to the Internet leaves through it.
    pub default_route: bool,
}

/// Who answered a ping.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Echo {
    pub from: Ipv4Addr,
    pub took: Duration,
    /// There is nothing further on: it is the destination, or who says that it cannot be reached.
    pub last: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TcpStats {
    pub rtt_us: Option<u32>,
    pub retransmits: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub started_ms: u64,
    pub parent_pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub command_line: Option<String>,
    pub user: Option<String>,
}
