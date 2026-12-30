//! What is usual on this machine, and what was not.

use std::{
    collections::{BTreeMap, BTreeSet},
    hash::{DefaultHasher, Hash, Hasher},
    net::IpAddr,
};

use controller_protocol::{
    Alert, AlertCommand, AlertKind, AlertStatus, Column, Pointed, ProxyKind, ProxyOrigin,
    ProxySetting, Severity, Signature, SignatureStatus, What,
};
use serde::{Deserialize, Serialize};

use crate::{
    firewall::shape,
    places::far,
    system::Adapter,
    view::{self, Cell, Table},
};

const HOUR_MS: u64 = 60 * 60_000;
/// For this long everything is usual.
const LEARNING_MS: u64 = 24 * HOUR_MS;
const KEPT_MS: u64 = 30 * 24 * HOUR_MS;
/// After this it is no longer worth a card.
const RECENT_MS: u64 = 10 * 60_000;
/// Nobody reads more: the oldest goes.
const MOST: usize = 1_000;
/// From here on, Windows hands ports out: they are different each time.
pub const PASSING: u16 = 49_152;

/// From so many names on, the `hosts` file is a list of what is not to be seen.
const LONG_LIST: usize = 5_000;
/// How many of its names are told at once.
const SHOWN: usize = 3;

/// Through these, this machine is used from another: SSH, Telnet, Remote Desktop, VNC and the
/// remote commands of Windows.
const REMOTE: [u16; 6] = [22, 23, 3_389, 5_900, 5_985, 5_986];

pub fn is_remote(port: u16) -> bool {
    REMOTE.contains(&port)
}

/// Nobody reads more ports of a program.
const PORTS: usize = 100;

/// How much it matters. It may change once it is known who signs it.
pub fn severity(alert: &Alert) -> Severity {
    use SignatureStatus::{Invalid, Pending, Unsigned, Valid};
    let signed = alert.signature.as_ref().map(|signature| signature.status);
    match &alert.what {
        What::Listed { .. } => Severity::Critical,
        What::Connected { .. } if signed == Some(Invalid) => Severity::Critical,
        // Whoever wants to go unnoticed takes the name of another.
        What::Connected { moved: true, .. } if signed == Some(Unsigned) => Severity::Critical,
        What::Connected { .. } if matches!(signed, Some(Valid | Pending)) => Severity::Usual,
        What::Listening { port, .. } if is_remote(*port) => Severity::Critical,
        What::Listening { .. } if matches!(signed, Some(Valid | Pending)) => Severity::Usual,
        What::Connected { .. } | What::Listening { .. } | What::Spike { .. } => Severity::Review,
        What::Proxy { now } if now.is_empty() => Severity::Usual,
        What::Proxy { .. } => Severity::Critical,
        What::Dns { now, .. } => match now.iter().any(|ip| leads(ip) == Severity::Critical) {
            true => Severity::Critical,
            false => Severity::Review,
        },
        // The first one is the one that matters most.
        What::Hosts { names, .. } => names
            .first()
            .map_or(Severity::Usual, |name| leads(&name.address)),
    }
}

/// To the Internet, to the local network or, to be blocked, to nowhere.
fn leads(address: &str) -> Severity {
    match address.parse::<IpAddr>() {
        Ok(ip) if far(ip).is_some() => Severity::Critical,
        Ok(ip) if ip.is_loopback() || ip.is_unspecified() => Severity::Usual,
        _ => Severity::Review,
    }
}

/// Programs go by file name, like in `Usage`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Alerts {
    /// `None`: it has not started yet.
    learning_until_ms: Option<u64>,
    /// Those that have connected.
    programs: BTreeSet<String>,
    /// And from where, whatever the version: another one may take the name of a known one.
    folders: BTreeMap<String, BTreeSet<String>>,
    /// The networks with a bad name that each one has connected to. Empty: where is not kept.
    met: BTreeMap<String, BTreeSet<String>>,
    ports: BTreeMap<String, BTreeSet<u16>>,
    /// Those told about for opening ports, by folder: the next ones only go to their row.
    openers: BTreeSet<String>,
    /// The last day each one used too much.
    spikes: BTreeMap<String, u32>,
    /// `None`: not known yet.
    proxies: Option<Vec<ProxySetting>>,
    /// By adapter, the servers that have been set by hand. `None`: not known yet.
    dns: Option<BTreeMap<String, BTreeSet<IpAddr>>>,
    /// The names there have been, and next to them the addresses of the Internet they led to.
    hosts: Option<BTreeSet<String>>,
    /// Of the last text read.
    #[serde(skip)]
    hosts_read: Option<u64>,
    off: BTreeSet<AlertKind>,
    muted: BTreeSet<String>,
    /// Oldest first.
    list: Vec<Alert>,
    last_id: u64,
    /// Those whose card was shown.
    carded: BTreeSet<u64>,
    /// What can be brought back, the last one at the end.
    #[serde(skip)]
    removed: Vec<Removed>,
}

/// What was removed at once.
#[derive(Debug, Clone, PartialEq)]
struct Removed {
    alerts: Vec<Alert>,
    /// Those that are no longer told about since then.
    muted: Vec<String>,
}

/// Of an alert about ports, which program it is about. Those of remote control are told one by one.
fn opener(name: Option<&String>, path: Option<&String>, what: &What) -> Option<String> {
    match what {
        What::Listening { port, .. } if !is_remote(*port) => {
            path.map(|path| shape(path)).or_else(|| name.cloned())
        }
        _ => None,
    }
}

/// Puts these ports before those of the alert.
fn join(what: &mut What, with: &What) {
    if let What::Listening { port, more } = what
        && let What::Listening {
            port: new,
            more: rest,
        } = with
    {
        more.insert(0, std::mem::replace(port, *new));
        more.splice(0..0, rest.iter().copied());
        more.truncate(PORTS - 1);
    }
}

/// Who it is about.
pub struct Who {
    pub name: String,
    pub path: Option<String>,
    pub signature: Signature,
}

impl Alerts {
    /// `used`: the programs that are already known to use the network.
    pub fn start(&mut self, used: impl Iterator<Item = String>, now_ms: u64) {
        if self.learning_until_ms.is_none() {
            self.learning_until_ms = Some(now_ms + LEARNING_MS);
            self.programs.extend(used);
        }
        // Nobody is checking it any more.
        for alert in &mut self.list {
            if let Some(signature) = &mut alert.signature
                && signature.status == SignatureStatus::Pending
            {
                signature.status = SignatureStatus::Unknown;
            }
        }
        // Up to 0.4.10 there was one for each port.
        for alert in std::mem::take(&mut self.list) {
            let own = opener(alert.name.as_ref(), alert.path.as_ref(), &alert.what);
            if let Some(row) = self.row(own.as_ref()) {
                row.seen &= alert.seen;
                join(&mut row.what, &alert.what);
                continue;
            }
            self.openers.extend(own);
            self.list.push(alert);
        }
    }

    /// The alert about the ports of this program.
    fn row(&mut self, own: Option<&String>) -> Option<&mut Alert> {
        let own = own?;
        self.list.iter_mut().find(|alert| {
            opener(alert.name.as_ref(), alert.path.as_ref(), &alert.what).as_ref() == Some(own)
        })
    }

    /// The first time, whether its name was known from another folder.
    pub fn connects(&mut self, name: &str, path: Option<&str>) -> Option<bool> {
        let folder = path.map(shape);
        let own = self.folders.get(name);
        let unseen = folder.filter(|folder| own.is_none_or(|all| !all.contains(folder)));
        // Of those only known by name, the first folder is learned without telling.
        let others = own.is_some_and(|all| !all.is_empty());
        let new = !self.programs.contains(name);
        let told = (new || others && unseen.is_some())
            .then(|| path.is_some_and(|path| self.moved(name, path)));
        if new {
            self.programs.insert(name.into());
        }
        if let Some(folder) = unseen {
            self.folders.entry(name.into()).or_default().insert(folder);
        }
        told
    }

    /// Whether its name is known, but only from other folders. Windows does not tell capitals apart.
    pub fn moved(&self, name: &str, path: &str) -> bool {
        let same = self
            .folders
            .iter()
            .filter(|(known, _)| known.eq_ignore_ascii_case(name));
        let mut folders = same.flat_map(|(_, all)| all).peekable();
        folders.peek().is_some() && folders.all(|folder| *folder != shape(path))
    }

    /// `true` the first time that it connects to this network, which has a bad name.
    pub fn meets(&mut self, name: &str, network: &str) -> bool {
        let known = self.met.entry(name.into()).or_default();
        !known.contains(network) && known.insert(network.into())
    }

    /// `true` the first time.
    pub fn listens(&mut self, name: &str, port: u16) -> bool {
        let port = port.min(PASSING);
        let known = self.ports.get(name).is_some_and(|all| all.contains(&port));
        !known && self.ports.entry(name.into()).or_default().insert(port)
    }

    /// `true` the first time that day.
    pub fn spikes(&mut self, name: &str, today: u32) -> bool {
        let told = self.spikes.get(name) == Some(&today);
        !told && self.spikes.insert(name.into(), today) != Some(today)
    }

    /// The proxies there are now.
    pub fn proxies(&mut self, all: &[ProxySetting], now_ms: u64) {
        // What each program has in its environment, and what does not go through one, are not a
        // change of proxy. Looking for one on the network comes and goes with the network.
        let windows = |proxy: &&ProxySetting| {
            matches!(proxy.origin, ProxyOrigin::User | ProxyOrigin::Machine)
                && matches!(proxy.kind, ProxyKind::Server | ProxyKind::Script)
        };
        let now: Vec<_> = all.iter().filter(windows).cloned().collect();
        let before = self.proxies.replace(now.clone());
        if before.is_some_and(|before| before != now) {
            self.raise(None, What::Proxy { now }, now_ms);
        }
    }

    /// The DNS servers of each card, when somebody has set them by hand.
    pub fn dns(&mut self, adapters: &[Adapter], now_ms: u64) {
        let first = self.dns.is_none();
        let mut told = Vec::new();
        let known = self.dns.get_or_insert_default();
        // A VPN sets its own each time it connects.
        let cards = adapters.iter().filter(|one| one.physical && !one.tunnel);
        for card in cards.filter(|card| !card.own_dns.is_empty()) {
            let servers = known.entry(card.id.clone()).or_default();
            let before = servers.len();
            servers.extend(card.own_dns.iter().copied());
            if servers.len() > before {
                told.push(What::Dns {
                    adapter: card.name.clone(),
                    now: card.own_dns.iter().map(IpAddr::to_string).collect(),
                });
            }
        }
        for what in told.into_iter().filter(|_| !first) {
            self.raise(None, what, now_ms);
        }
    }

    /// What the `hosts` file says now.
    pub fn hosts(&mut self, text: &str, now_ms: u64) {
        let mut hasher = DefaultHasher::new();
        text.hash(&mut hasher);
        let print = Some(hasher.finish());
        if std::mem::replace(&mut self.hosts_read, print) == print {
            return;
        }
        // With too many from other times, it starts over.
        let before = self.hosts.take();
        let before = before.filter(|known| known.len() <= 4 * LONG_LIST);
        let first = before.is_none();
        let known = self.hosts.insert(before.unwrap_or_default());
        let all = pointed(text);
        let long = all.len() > LONG_LIST;
        let mut told = Vec::new();
        for (name, ip) in all {
            // Where it leads only matters if it is out there: a program that changes the address of
            // this machine in it does so every time.
            let there = far(ip).map(|ip| format!("{name} {ip}"));
            if there.is_none() && long {
                continue; // a list of what is not to be seen
            }
            let unseen = known.insert(name.clone());
            if there.map_or(unseen, |there| known.insert(there)) {
                let address = ip.to_string();
                told.push(Pointed { name, address });
            }
        }
        // Those that matter most are the ones that are told.
        told.sort_by_key(|name| leads(&name.address) as u8);
        let total = told.len() as u32;
        if total > 0 && !first {
            told.truncate(SHOWN);
            self.raise(None, What::Hosts { names: told, total }, now_ms);
        }
    }

    /// Puts it in the list, unless it is not to be told.
    pub fn raise(&mut self, who: Option<Who>, what: What, now_ms: u64) {
        let muted = who
            .as_ref()
            .is_some_and(|who| self.muted.contains(&who.name));
        // A bad name is not a matter of what is usual.
        let learning = self.learning(now_ms).is_some() && what.kind() != AlertKind::Listed;
        let (name, path, signature) = match who {
            Some(who) => (Some(who.name), who.path, Some(who.signature)),
            None => (None, None, None),
        };
        // What Ackwatch itself does is no news.
        let here = std::env::current_exe().ok();
        let here = here.as_ref().and_then(|here| here.to_str());
        let itself = here.zip(path.as_deref());
        let itself = itself.is_some_and(|(here, path)| here.eq_ignore_ascii_case(path));
        if learning || self.off.contains(&what.kind()) || muted || itself {
            return;
        }
        let own = opener(name.as_ref(), path.as_ref(), &what);
        if let Some(row) = self.row(own.as_ref()) {
            row.signature = signature; // the file may be another one by now
            return join(&mut row.what, &what);
        }
        // It was already told, and removed.
        if own.is_some_and(|own| !self.openers.insert(own)) {
            return;
        }
        self.last_id += 1;
        self.list.push(Alert {
            id: self.last_id,
            at_ms: now_ms,
            seen: false,
            name,
            path,
            signature,
            what,
        });
        let extra = self.list.len().saturating_sub(MOST);
        self.list.drain(..extra);
    }

    /// The clock may be wrong for a while. `sure`: it has said the same for days.
    pub fn expire(&mut self, now_ms: u64, sure: bool) {
        let most = now_ms + LEARNING_MS;
        self.learning_until_ms = self.learning_until_ms.map(|until| until.min(most));
        if sure {
            self.list.retain(|alert| alert.at_ms + KEPT_MS > now_ms);
            let first = self.list.first().map_or(self.last_id, |alert| alert.id);
            self.carded.retain(|id| *id >= first);
        }
    }

    pub fn signed(&mut self, path: &str, signature: &Signature) {
        for alert in &mut self.list {
            if alert.path.as_deref() == Some(path)
                && let Some(known) = &mut alert.signature
                && known.status == SignatureStatus::Pending
            {
                *known = signature.clone();
            }
        }
    }

    /// The history has been deleted, and this says the same.
    pub fn forget_places(&mut self) {
        self.met.clear();
        for alert in &mut self.list {
            if let What::Connected {
                remote,
                host,
                place,
                ..
            }
            | What::Listed {
                remote,
                host,
                place,
            } = &mut alert.what
            {
                (*remote, *host, *place) = (None, None, None);
            }
        }
    }

    pub fn command(&mut self, command: AlertCommand) {
        let mut see = |which: &dyn Fn(&Alert) -> bool| {
            let seen = self.list.iter_mut().filter(|alert| which(alert));
            seen.for_each(|alert| alert.seen = true);
        };
        match command {
            AlertCommand::Told { id } => drop(self.carded.insert(id)),
            AlertCommand::Seen { id } => see(&|alert| alert.id == id),
            AlertCommand::Left => {
                see(&|alert| severity(alert) != Severity::Critical);
                self.removed.clear();
            }
            AlertCommand::Kind { kind, on: true } => drop(self.off.remove(&kind)),
            AlertCommand::Kind { kind, on: false } => drop(self.off.insert(kind)),
            AlertCommand::Mute { names, on: false } => {
                self.muted.retain(|name| !names.contains(name));
            }
            AlertCommand::Mute { names, on: true } => {
                let new = names.iter().filter(|name| !self.muted.contains(*name));
                let muted = new.cloned().collect();
                self.muted.extend(names.iter().cloned());
                let about = |alert: &Alert| {
                    let name = alert.name.as_ref();
                    name.is_some_and(|name| names.contains(name))
                };
                self.remove(about, muted);
            }
            AlertCommand::Remove { ids } => self.remove(|alert| ids.contains(&alert.id), vec![]),
            AlertCommand::Clear { .. } => {} // the monitor says which ones they are
            AlertCommand::Undo => {
                if let Some(last) = self.removed.pop() {
                    self.muted.retain(|name| !last.muted.contains(name));
                    self.list.extend(last.alerts);
                    self.list.sort_by_key(|alert| alert.id);
                }
            }
        }
    }

    /// Takes them out of the list. What was learned stays: they are not told again.
    fn remove(&mut self, which: impl Fn(&Alert) -> bool, muted: Vec<String>) {
        let alerts: Vec<_> = self.list.extract_if(.., |alert| which(alert)).collect();
        if !alerts.is_empty() || !muted.is_empty() {
            self.removed.push(Removed { alerts, muted });
        }
    }

    fn learning(&self, now_ms: u64) -> Option<u64> {
        self.learning_until_ms.filter(|until| now_ms < *until)
    }

    pub fn status(&self, now_ms: u64) -> AlertStatus {
        let unseen = |which| {
            let all = self.list.iter().filter(|alert| !alert.seen);
            all.filter(move |alert| severity(alert) == which)
        };
        let critical = unseen(Severity::Critical).count();
        let mut cards = unseen(Severity::Critical).filter(|alert| {
            !self.carded.contains(&alert.id)
                && now_ms.saturating_sub(alert.at_ms) < RECENT_MS
                && !self.off.contains(&alert.what.kind())
        });
        AlertStatus {
            watching: true,
            learning_until_ms: self.learning(now_ms),
            notice: cards.next().cloned(),
            unseen: (critical + unseen(Severity::Review).count()) as u32,
            critical: critical as u32,
            off: self.off.iter().copied().collect(),
            muted: self.muted.iter().cloned().collect(),
            removed: self.removed.last().map_or(0, |last| last.alerts.len()) as u32,
        }
    }

    pub fn rows(&self) -> Vec<Alert> {
        self.list.clone()
    }
}

/// The names of a `hosts` file, each with its address.
fn pointed(text: &str) -> Vec<(String, IpAddr)> {
    let line = |line: &str| {
        let mut words = line.split('#').next()?.split_whitespace();
        let ip = words.next()?.split('%').next()?.parse().ok()?;
        let names = words.filter(|name| name.len() < 254); // a longer one is not a name
        Some(
            names
                .map(|name| (name.to_lowercase(), ip))
                .collect::<Vec<_>>(),
        )
    };
    text.lines().filter_map(line).flatten().collect()
}

pub struct AlertTable {
    /// For the names of the countries.
    pub spanish: bool,
}

impl AlertTable {
    fn details(&self, what: &What) -> Vec<String> {
        match what {
            What::Connected {
                remote,
                host,
                place,
                ..
            }
            | What::Listed {
                remote,
                host,
                place,
            } => {
                let port = remote.as_ref().map(|remote| remote.port);
                let site = host.as_ref().or(remote.as_ref().map(|remote| &remote.ip));
                let site = site.zip(port).map(|(site, port)| format!("{site}:{port}"));
                let known = place;
                let place = |column| match view::place(known.as_ref(), column, self.spanish) {
                    Some(Cell::Text(text)) => Some(text),
                    _ => None,
                };
                let network = known.as_ref().and_then(|place| place.listed.clone());
                let all = [site, place(Column::Country), place(Column::Owner), network];
                all.into_iter().flatten().collect()
            }
            What::Listening { port, more } => {
                let all = std::iter::once(port).chain(more);
                all.map(u16::to_string).collect()
            }
            What::Spike { used, usual } => vec![used.to_string(), usual.to_string()],
            What::Proxy { now } => now.iter().map(|proxy| proxy.value.clone()).collect(),
            What::Dns { adapter, now } => std::iter::once(adapter).chain(now).cloned().collect(),
            What::Hosts { names, .. } => {
                let text = |one: &Pointed| format!("{} {}", one.name, one.address);
                names.iter().map(text).collect()
            }
        }
    }
}

impl Table for AlertTable {
    type Item = Alert;
    const COLUMNS: &'static [Column] = &[
        Column::LastSeen,
        Column::Severity,
        Column::Alert,
        Column::Name,
        Column::Info,
        Column::Signature,
        Column::Path,
    ];

    fn cell(&self, alert: &Alert, column: Column) -> Option<Cell> {
        match column {
            Column::LastSeen => Some(Cell::Number(alert.at_ms)),
            Column::Severity => Some(Cell::label(severity(alert))),
            Column::Alert => Some(Cell::label(alert.what.kind())),
            Column::Name => Some(Cell::text(alert.name.as_ref()?)),
            Column::Info => {
                let details = self.details(&alert.what);
                (!details.is_empty()).then(|| Cell::Text(details.join(" · ")))
            }
            Column::Signature => Some(Cell::label(alert.signature.as_ref()?.status)),
            Column::Path => Some(Cell::text(alert.path.as_ref()?)),
            _ => None,
        }
    }

    fn haystack(&self, alert: &Alert) -> String {
        let mut text = self.details(&alert.what);
        text.extend(alert.name.clone());
        text.extend(alert.path.clone());
        text.extend(
            alert
                .signature
                .as_ref()
                .and_then(|signature| signature.signer.clone()),
        );
        text.join("\n")
    }

    fn tie(&self, alert: &Alert) -> u64 {
        alert.id
    }
}
