//! The state of the live monitor. No threads or clock: everything comes in as parameters.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr, SocketAddrV4},
    sync::Arc,
};

use controller_protocol::{
    AdapterRow, Alert, AlertCommand, AlertStatus, By, CaptureAdapter, Check, Column, ConnectionRow,
    CustomRule, Endpoint, ErrorCode, Event, Exposure, Level, LocalProxy, Nearby, NetworkStatus,
    Past, PortRow, ProcessKey, ProcessRow, Proto, ProxyLookup, ProxyProtocol, ProxyScan,
    ProxySetting, Query, Quota, QuotaNotice, Reach, RowState, Scope, Severity, Signature,
    SignatureStatus, TcpState, TopProcess, Trace, UsageRow, View, What, can_be_cut,
};

/// Seconds of the whole machine that are kept.
const MINUTE: usize = 60;
/// A connection goes into the history with its address if its name has not arrived by then.
const NAME_WAIT_MS: u64 = 10_000;

use crate::{
    alerts::{AlertTable, Alerts, PASSING, Who, severity},
    flows::{CLOSED_VISIBLE_MS, Flow, Flows, Listener},
    inbound::{Inbound, Waiting},
    journal::{Found, Journal, Route, Shelf, Sum, Want},
    names::Names,
    packets::{Ends, Program},
    places::{Atlas, Places},
    processes::{Process, Processes},
    rule::{self, Known, near},
    system::{Adapter, Counters, Coverage, ProcessInfo, Socket, SourceEvent, TcpStats},
    usage::Usage,
    view::{self, Cell, Table},
};

pub struct Monitor {
    coverage: Coverage,
    flows: Flows,
    processes: Processes,
    names: Names,
    places: Arc<Places>,
    usage: Usage,
    journal: Journal,
    /// `None`: what is usual could not be read yet.
    alerts: Option<Alerts>,
    today: u32,
    network: NetworkStatus,
    /// Last reading of the adapters and when it was taken.
    counters: Option<(Counters, u64)>,
    /// Download and upload per second in the last minute, oldest first.
    totals: VecDeque<(u64, u64)>,
    has_tunnel: bool,
    /// `None`: Windows has not said what its firewall does.
    inbound: Option<Inbound>,
    /// The addresses of this machine.
    addresses: HashSet<IpAddr>,
    capture_adapters: Vec<CaptureAdapter>,
    /// The tunnel reports what goes on inside it. Kernel ones do not.
    tunnel_seen: bool,
    lost_events: u64,
    /// When the first snapshot was taken: what was already in it is not new.
    first_processes_ms: Option<u64>,
    first_sockets_ms: Option<u64>,
    signatures: HashMap<String, Signature>,
    usage_damaged: bool,
    pending_paths: HashSet<String>,
    /// Last flow looked up by `stats_targets`.
    stats_cursor: u64,
}

// What the thread feeds it.
impl Monitor {
    pub fn new(coverage: Coverage) -> Self {
        Self {
            coverage,
            flows: Flows::default(),
            processes: Processes::default(),
            names: Names::default(),
            places: Arc::default(),
            usage: Usage::default(),
            journal: Journal::default(),
            alerts: None,
            today: 0,
            network: NetworkStatus::default(),
            counters: None,
            totals: VecDeque::new(),
            has_tunnel: false,
            inbound: None,
            addresses: HashSet::new(),
            capture_adapters: Vec::new(),
            tunnel_seen: false,
            lost_events: 0,
            first_processes_ms: None,
            first_sockets_ms: None,
            signatures: HashMap::new(),
            usage_damaged: false,
            pending_paths: HashSet::new(),
            stats_cursor: 0,
        }
    }

    pub fn set_places(&mut self, places: Arc<Places>) {
        self.places = places;
    }

    pub fn places(&self) -> Arc<Places> {
        self.places.clone()
    }

    pub fn set_coverage(&mut self, coverage: Coverage) {
        self.coverage = coverage;
    }

    pub fn apply(&mut self, event: SourceEvent, now_ms: u64) {
        match event {
            SourceEvent::Traffic {
                proto,
                local,
                remote,
                pid,
                received,
                bytes,
            } => {
                let owner = self.processes.current(pid);
                let scope = self
                    .flows
                    .traffic(proto, local, remote, owner, received, bytes, now_ms);
                self.tunnel_seen |= scope == Scope::Tunnel;
                // It is already in the account of whoever sent it into the tunnel.
                let again = self.tunnel_seen && scope == Scope::Carrier;
                if let Some(owner) = owner.filter(|_| !again) {
                    self.processes.traffic(owner, scope, received, bytes);
                }
            }
            SourceEvent::TcpClosed { local, remote } => self.flows.close(local, remote, now_ms),
            SourceEvent::Resolved {
                pid,
                name,
                addresses,
            } => {
                if let Some(owner) = self.processes.current(pid) {
                    self.names.asked(owner, &name, &addresses, now_ms);
                }
            }
            SourceEvent::ProcessStarted(info) => {
                self.note_path(&info);
                self.processes.started(info, now_ms);
            }
            SourceEvent::ProcessStopped { pid, started_ms } => {
                self.processes.stopped(pid, started_ms, now_ms);
            }
        }
    }

    pub fn set_processes(&mut self, all: Vec<ProcessInfo>, now_ms: u64) {
        for info in &all {
            self.note_path(info);
        }
        self.processes.reconcile(all, now_ms);
        self.first_processes_ms.get_or_insert(now_ms);
    }

    pub fn set_sockets(&mut self, sockets: &[Socket], now_ms: u64) {
        let processes = &self.processes;
        self.flows
            .reconcile(sockets, |pid| processes.current(pid), now_ms);
        self.first_sockets_ms.get_or_insert(now_ms);
        self.note_ports(now_ms);
    }

    /// Tells about those that can be reached from the network, the first time. UDP ones change all
    /// the time.
    fn note_ports(&mut self, now_ms: u64) {
        let Some(mut alerts) = self.alerts.take() else {
            return;
        };
        let told = |port: &Port| {
            port.closed_ms.is_none() && port.proto == Proto::Tcp && self.exposure(port).reachable()
        };
        for port in self.ports().into_iter().filter(told) {
            let owner = port.owner.and_then(|owner| self.processes.get(owner));
            if let Some(owner) = owner
                && alerts.listens(&owner.info.name, port.number)
            {
                let what = What::Listening {
                    port: port.number,
                    more: vec![],
                };
                alerts.raise(Some(self.who(owner)), what, now_ms);
            }
        }
        self.alerts = Some(alerts);
    }

    fn exposure(&self, port: &Port) -> Exposure {
        if port.addresses.iter().all(IpAddr::is_loopback) {
            return Exposure::Local;
        }
        let owner = port.owner.and_then(|owner| self.processes.get(owner));
        let (Some(inbound), Some(owner)) = (&self.inbound, owner) else {
            return Exposure::ExposedUnknown;
        };
        inbound.exposure(&Waiting {
            proto: port.proto,
            port: port.number,
            name: &owner.info.name,
            path: owner.info.path.as_deref(),
            services: &owner.services,
        })
    }

    fn who(&self, process: &Process) -> Who {
        Who {
            name: process.info.name.clone(),
            path: process.info.path.clone(),
            signature: self.signature(process),
        }
    }

    /// There are connections from unknown processes: time to ask for the list again.
    pub fn has_strangers(&self, sockets: &[Socket]) -> bool {
        let alive = |pid| {
            let key = self.processes.current(pid)?;
            self.processes.get(key)?.stopped_ms.is_none().then_some(())
        };
        sockets
            .iter()
            .filter_map(|socket| socket.pid)
            .any(|pid| alive(pid).is_none())
    }

    pub fn set_adapters(&mut self, adapters: &[Adapter], now_ms: u64) {
        if let Some(alerts) = &mut self.alerts {
            alerts.dns(adapters, now_ms);
        }
        self.has_tunnel = adapters.iter().any(|adapter| adapter.tunnel);
        self.tunnel_seen &= self.has_tunnel;
        self.flows.set_adapters(adapters);
        // The machine's own is always there and leads nowhere.
        let real = |adapter: &&Adapter| {
            !adapter
                .addresses
                .iter()
                .all(|address| address.is_loopback())
        };
        let texts = |list: &[IpAddr]| list.iter().map(IpAddr::to_string).collect();
        let row = |adapter: &Adapter| AdapterRow {
            name: adapter.name.clone(),
            description: adapter.description.clone(),
            tunnel: adapter.tunnel,
            default_route: adapter.default_route,
            addresses: texts(&adapter.addresses),
            gateways: texts(&adapter.gateways),
            dns: texts(&adapter.dns),
            wifi: adapter.wifi.clone(),
        };
        let rows = adapters.iter().filter(real).map(row);
        self.network.adapters = Some(rows.collect());
        let addresses = adapters.iter().flat_map(|adapter| &adapter.addresses);
        self.addresses = addresses.copied().collect();
        let captured = adapters.iter().map(|adapter| CaptureAdapter {
            id: adapter.id.clone(),
            name: real(&adapter).then(|| adapter.name.clone()),
            default_route: adapter.default_route,
        });
        self.capture_adapters = captured.collect();
    }

    pub fn addresses(&self) -> &HashSet<IpAddr> {
        &self.addresses
    }

    pub fn capture_adapters(&self) -> &[CaptureAdapter] {
        &self.capture_adapters
    }

    /// Whose traffic it is, by PID. For UDP, `sockets` only says who has the port: what was
    /// seen going through goes first.
    pub fn owner(&self, (proto, local, remote): Ends, sockets: &[Socket]) -> Option<u32> {
        if let Some(owner) = self.flows.owner(proto, local, remote) {
            return Some(owner.pid);
        }
        let mut sockets = sockets.iter().filter(|socket| socket.proto == proto);
        let exact = |socket: &&Socket| socket.local == local && socket.remote == Some(remote);
        if let Some(socket) = sockets.clone().find(exact) {
            return socket.pid;
        }
        let waits =
            |socket: &&Socket| socket.remote.is_none() && socket.local.port() == local.port();
        let mut only = |on: &dyn Fn(IpAddr) -> bool| {
            let there = |socket: &&Socket| waits(socket) && on(socket.local.ip());
            let mut pids = sockets
                .by_ref()
                .clone()
                .filter(there)
                .filter_map(|socket| socket.pid);
            let pid = pids.next()?;
            pids.all(|other| other == pid).then_some(pid)
        };
        // Several programs may listen to what is sent to everyone: then it is not known.
        let everyone = match local.ip() {
            IpAddr::V4(ip) => ip.is_multicast() || ip.is_broadcast() || ip.octets()[3] == 255,
            IpAddr::V6(ip) => ip.is_multicast(),
        };
        only(&|ip| ip == local.ip()).or_else(|| only(&|ip| everyone || ip.is_unspecified()))
    }

    pub fn program(&self, pid: u32) -> Option<Program> {
        let process = self.processes.get(self.processes.current(pid)?)?;
        Some(Program {
            key: Some(process.key),
            name: process.info.name.clone(),
            path: process.info.path.clone(),
            services: process.services.clone(),
        })
    }

    /// Without adapters the speed is unknown: repeating the last one would be a lie.
    pub fn set_counters(&mut self, counters: Counters, now_ms: u64) {
        if counters.is_empty() {
            self.counters = None;
            self.totals.clear();
            return;
        }
        let Some((last, last_ms)) = self.counters.replace((counters.clone(), now_ms)) else {
            return;
        };
        // Adapter by adapter: one that reappears or resets is not traffic from now.
        let mut grown = (0, 0);
        for (id, (down, up)) in counters {
            if let Some(last) = last.get(&id) {
                grown.0 += down.saturating_sub(last.0);
                grown.1 += up.saturating_sub(last.1);
            }
        }
        let elapsed_ms = now_ms.saturating_sub(last_ms).max(1);
        let per_second = |bytes: u64| bytes.saturating_mul(1_000) / elapsed_ms;
        if self.totals.len() == MINUTE {
            self.totals.pop_front();
        }
        self.totals
            .push_back((per_second(grown.0), per_second(grown.1)));
    }

    pub fn set_services(&mut self, mut services: HashMap<u32, Vec<String>>) {
        for process in self.processes.iter_mut() {
            if process.stopped_ms.is_none() {
                process.services = services.remove(&process.key.pid).unwrap_or_default();
            }
        }
    }

    pub fn set_proxies(&mut self, proxies: Vec<ProxySetting>, now_ms: u64) {
        if let Some(alerts) = &mut self.alerts {
            alerts.proxies(&proxies, now_ms);
        }
        self.network.proxies = Some(proxies);
    }

    pub fn set_inbound(&mut self, inbound: Inbound) {
        self.inbound = Some(inbound);
    }

    pub fn set_hosts(&mut self, text: &str, now_ms: u64) {
        if let Some(alerts) = &mut self.alerts {
            alerts.hosts(text, now_ms);
        }
    }

    /// An answer to something no longer asked is dropped.
    pub fn set_lookup(&mut self, lookup: ProxyLookup) {
        let current = self.network.lookup.as_ref().map(|lookup| &lookup.url);
        if lookup.answer.is_none() || current == Some(&lookup.url) {
            self.network.lookup = Some(lookup);
        }
    }

    pub fn set_scan(&mut self, scan: ProxyScan) {
        self.network.scan = Some(scan);
    }

    pub fn check(&self) -> Option<&Check> {
        self.network.check.as_ref()
    }

    pub fn nearby(&self) -> Option<&Nearby> {
        self.network.nearby.as_ref()
    }

    pub fn set_check(&mut self, check: Check) {
        self.network.check = Some(check);
    }

    pub fn set_nearby(&mut self, nearby: Nearby) {
        self.network.nearby = Some(nearby);
    }

    /// The last one, to be changed.
    pub fn route(&mut self) -> &mut Option<Trace> {
        &mut self.network.route
    }

    pub fn set_names(&mut self, names: HashMap<IpAddr, String>) {
        self.names.remember(names);
    }

    pub fn set_signature(&mut self, path: &str, signature: Signature) {
        if let Some(alerts) = &mut self.alerts {
            alerts.signed(path, &signature);
        }
        self.signatures.insert(path.into(), signature);
    }

    pub fn set_lost_events(&mut self, lost: u64) {
        self.lost_events = lost;
    }

    /// Connections due an RTT request: in turns, at most `max`.
    pub fn stats_targets(&mut self, max: usize) -> Vec<(SocketAddr, SocketAddr)> {
        let mut targets: Vec<_> = self
            .flows
            .iter()
            .filter(|flow| {
                flow.tcp_state == Some(TcpState::Established)
                    && flow.closed_ms.is_none()
                    && flow.scope != Scope::Loopback
            })
            .map(|flow| (flow.id, (flow.local, flow.remote)))
            .collect();
        targets.sort_unstable_by_key(|(id, _)| *id);
        let after = targets.partition_point(|(id, _)| *id <= self.stats_cursor);
        targets.drain(..after);
        let last_turn = targets.len() <= max;
        targets.truncate(max);
        self.stats_cursor = match targets.last() {
            Some((id, _)) if !last_turn => *id,
            _ => 0,
        };
        targets.into_iter().map(|(_, ends)| ends).collect()
    }

    pub fn set_stats(
        &mut self,
        targets: &[(SocketAddr, SocketAddr)],
        stats: Vec<Option<TcpStats>>,
    ) {
        for ((local, remote), stats) in targets.iter().zip(stats) {
            self.flows.set_stats(*local, *remote, stats);
        }
    }

    /// Programs whose signature must be checked. Each is handed out once.
    pub fn take_pending_paths(&mut self) -> Vec<String> {
        self.pending_paths.drain().collect()
    }

    /// Puts what is new in the account of each application. Before `tick`, which forgets the
    /// processes that ended.
    pub fn count_usage(&mut self, today: u32) {
        self.today = today;
        if self.coverage.level != Level::Full {
            return;
        }
        self.usage.open(today);
        for process in self.processes.iter_mut() {
            let new = process.take_new();
            let name = process.full_name();
            if new != (0, 0) && !self.usage.ignored.contains(&name) {
                let path = process.info.path.as_deref();
                self.usage.add(today, &name, path, new);
            }
        }
    }

    /// Puts in the history what each connection has moved since the last time. Before `tick`,
    /// which forgets those that ended. `all`: also those whose name could still arrive.
    pub fn note_history(&mut self, hour: u8, now_ms: u64, all: bool) {
        if self.coverage.level != Level::Full {
            return;
        }
        let listening = self.flows.listening().iter();
        let listening = listening.filter(|held| held.proto == Proto::Tcp);
        let listening: HashSet<_> = listening.map(|held| held.local.port()).collect();
        // Where each one connects is only kept with the history.
        let kept = !self.usage.no_history;
        let atlas = self.places.atlas();
        let mut first = Vec::new();
        for flow in self.flows.iter_mut() {
            let now = (flow.down_bytes, flow.up_bytes);
            let before = flow.noted.unwrap_or_default();
            let named = flow.host.as_ref().is_some_and(|host| !host.guess);
            let waited = now_ms.saturating_sub(flow.first_seen_ms) >= NAME_WAIT_MS;
            let ready = all || named || waited || flow.closed_ms.is_some();
            if now == before || flow.scope == Scope::Loopback || !ready {
                continue;
            }
            let new = flow.noted.replace(now).is_none();
            if self.tunnel_seen && flow.scope == Scope::Carrier {
                continue;
            }
            let owner = flow.owner.and_then(|owner| self.processes.get(owner));
            let (local, remote) = (flow.local.port(), flow.remote.port());
            let inbound = match flow.proto {
                Proto::Tcp => listening.contains(&local),
                // It is not said who started: the port that is not one of the passing ones is
                // that of the service.
                Proto::Udp => remote >= PASSING && local < PASSING,
            };
            let host = flow.host.as_ref().map(|host| host.name.clone());
            if let (Some(owner), Some(alerts)) = (owner, &mut self.alerts)
                && !inbound
                && reach(flow) == Reach::Internet
            {
                let name = &owner.info.name;
                if let Some(moved) = alerts.connects(name, owner.info.path.as_deref()) {
                    first.push((owner.key, flow.remote, host.clone(), Some(moved)));
                }
                // Anyone can send a datagram here: it counts if it is answered.
                if let Some(network) = atlas.listed(flow.remote.ip())
                    && (flow.proto == Proto::Tcp || now.1 > 0)
                    && alerts.meets(name, if kept { network } else { "" })
                {
                    first.push((owner.key, flow.remote, host.clone(), None));
                }
            }
            let name = owner.map(Process::full_name).unwrap_or_default();
            if self.usage.no_history || self.usage.ignored.contains(&name) {
                continue;
            }
            let route = Route {
                name,
                host: host.unwrap_or_else(|| flow.remote.ip().to_string()),
                port: if inbound { local } else { remote },
                inbound,
                proto: flow.proto,
                country: atlas.code(flow.remote.ip()),
            };
            let sum = Sum {
                down: now.0 - before.0,
                up: now.1 - before.1,
                connections: new.into(),
            };
            self.journal.add(self.today, hour, route, sum);
        }
        // Without `moved`, it is for the bad name of the network.
        for (owner, remote, host, moved) in first {
            let Some(who) = self.processes.get(owner).map(|owner| self.who(owner)) else {
                continue;
            };
            let place = atlas.of(remote.ip()).filter(|_| kept);
            let remote = kept.then(|| endpoint(remote));
            let host = host.filter(|_| kept);
            let what = match moved {
                None => What::Listed {
                    remote,
                    host,
                    place,
                },
                Some(moved) => What::Connected {
                    remote,
                    host,
                    place,
                    moved,
                },
            };
            if let Some(alerts) = &mut self.alerts {
                alerts.raise(Some(who), what, now_ms);
            }
        }
    }

    /// From now on it tells what is not usual. `saved`: what was known.
    pub fn start_alerts(&mut self, mut saved: Alerts, now_ms: u64) {
        saved.start(self.usage.programs(), now_ms);
        self.alerts = Some(saved);
    }

    /// `None`: not started.
    pub fn alerts(&self) -> Option<&Alerts> {
        self.alerts.as_ref()
    }

    pub fn forget_places(&mut self) {
        if let Some(alerts) = &mut self.alerts {
            alerts.forget_places();
        }
    }

    /// Nor without permission to read what is usual.
    fn watched(&self) -> Result<&Alerts, Event> {
        self.counting()?;
        self.alerts.as_ref().ok_or_else(|| not_here(View::Alerts))
    }

    pub fn alert(&mut self, mut command: AlertCommand) -> Result<(), Event> {
        self.watched()?;
        if let AlertCommand::Clear { query } = &command {
            let all = query.severity == Some(Severity::Critical);
            let found = self.select_alerts(query)?.into_iter();
            let found = found.filter(|alert| all || severity(alert) != Severity::Critical);
            let ids = found.map(|alert| alert.id).collect();
            command = AlertCommand::Remove { ids };
        }
        if let Some(alerts) = &mut self.alerts {
            alerts.command(command);
        }
        Ok(())
    }

    /// Whether it has the name of a program that is known from another folder.
    pub fn moved(&self, name: &str, path: &str) -> bool {
        let alerts = self.alerts.as_ref();
        alerts.is_some_and(|alerts| alerts.moved(name, path))
    }

    pub fn alert_status(&self, now_ms: u64) -> AlertStatus {
        let watched = self.watched();
        watched.map_or_else(|_| AlertStatus::default(), |alerts| alerts.status(now_ms))
    }

    /// Those that use much more than usual, and the alerts that are too old.
    fn note_spikes(&mut self, now_ms: u64) {
        let Some(mut alerts) = self.alerts.take() else {
            return;
        };
        for (name, used, usual) in self.usage.spikes(self.today) {
            if alerts.spikes(&name, self.today) {
                let path = self.usage.path(&name);
                let known = path.as_ref().and_then(|path| self.signatures.get(path));
                let who = Who {
                    signature: known.cloned().unwrap_or(Signature {
                        status: SignatureStatus::Unknown,
                        signer: None,
                    }),
                    name,
                    path,
                };
                alerts.raise(Some(who), What::Spike { used, usual }, now_ms);
            }
        }
        alerts.expire(now_ms, self.usage.sure(self.today));
        self.alerts = Some(alerts);
    }

    pub fn journal(&mut self) -> &mut Journal {
        &mut self.journal
    }

    pub fn keep_history(&mut self, on: bool) -> Result<(), Event> {
        self.counting()?;
        self.usage.no_history = !on;
        Ok(())
    }

    pub fn keeps_history(&self) -> bool {
        self.coverage.level == Level::Full && !self.usage.no_history
    }

    pub fn history_wanted(&self, past: Past) -> Want {
        self.journal.want(past, self.today)
    }

    pub fn find_history(
        &self,
        shelf: &Shelf,
        want: &Want,
        by: By,
        query: &Query,
    ) -> Result<Found, Event> {
        let path = |name: &str| self.usage.path(name);
        let atlas = self.places.atlas();
        self.journal
            .find(shelf, want, by, query, path, atlas.countries())
    }

    pub fn merge_usage(&mut self, saved: Usage) {
        self.usage.merge(saved);
    }

    /// What had been saved could not be understood.
    pub fn lose_usage(&mut self) {
        self.usage_damaged = true;
    }

    pub fn usage(&self) -> &Usage {
        &self.usage
    }

    /// Without administrator what is used is not known, nor could the change be saved.
    fn counting(&self) -> Result<(), Event> {
        match self.coverage.level {
            Level::Full => Ok(()),
            Level::Basic => Err(Event::Error {
                code: ErrorCode::Unavailable,
                message: "traffic is not being measured".into(),
            }),
        }
    }

    pub fn set_quota(&mut self, name: &str, quota: Option<Quota>) -> Result<(), Event> {
        self.counting()?;
        if quota.is_some_and(|quota| quota.bytes == 0 || quota.block && !can_be_cut(name)) {
            return Err(Event::Error {
                code: ErrorCode::BadRequest,
                message: "that quota cannot be kept".into(),
            });
        }
        self.usage.set_quota(name, quota);
        Ok(())
    }

    pub fn ignore(&mut self, name: &str, on: bool) -> Result<(), Event> {
        self.counting()?;
        match on {
            true => self.usage.ignored.insert(name.into()),
            false => self.usage.ignored.remove(name),
        };
        Ok(())
    }

    pub fn quota_seen(&mut self, name: &str) {
        self.usage.seen(name, self.today);
    }

    /// Which applications have to be blocked, and what there is to tell.
    pub fn quotas(&self) -> (BTreeSet<String>, bool, Option<QuotaNotice>) {
        let watching = self.coverage.level == Level::Full && self.usage.has_quotas();
        let notice = self.usage.notice(self.today).filter(|_| watching);
        (self.usage.over(self.today), watching, notice)
    }

    /// Of what is going on, what these rules name.
    pub fn known(&self, rules: &[CustomRule]) -> Known {
        let paths = self.processes.iter();
        let paths = paths.filter_map(|process| process.info.path.as_deref());
        let adapters = self.capture_adapters.iter();
        let adapters = adapters.filter_map(|one| Some((one.name.clone()?, one.id.clone())));
        rule::known(rules, paths, self.names.all(), adapters)
    }

    /// Closes the seconds that have passed and removes what has expired.
    pub fn tick(&mut self, now_ms: u64) {
        self.note_spikes(now_ms);
        self.processes.sample(now_ms);
        self.flows.expire(now_ms);
        // Kept once known: the same address may have another name later.
        let nameless = |flow: &&mut Flow| {
            flow.scope != Scope::Loopback && flow.host.as_ref().is_none_or(|host| host.guess)
        };
        for flow in self.flows.iter_mut().filter(nameless) {
            let host = self
                .names
                .of(flow.owner, flow.remote.ip(), flow.first_seen_ms);
            if host.as_ref().is_some_and(|host| !host.guess) || flow.host.is_none() {
                flow.host = host;
            }
        }
        let in_use: HashSet<_> = self.flows.iter().filter_map(|flow| flow.owner).collect();
        self.processes.expire(now_ms, |key| in_use.contains(&key));
    }

    /// Records the program if the process is new: its file may have changed since last time.
    fn note_path(&mut self, info: &ProcessInfo) {
        let key = ProcessKey {
            pid: info.pid,
            started_ms: info.started_ms,
        };
        let known = self.processes.get(key).and_then(|p| p.info.path.as_ref());
        if let (None, Some(path)) = (known, &info.path) {
            self.pending_paths.insert(path.clone());
        }
    }
}

// What the interface asks for.
impl Monitor {
    pub fn status(&self) -> Event {
        let open_flows = self.flows.iter().filter(|flow| flow.closed_ms.is_none());
        let ports = self.ports();
        let open_ports = ports.iter().filter(|port| port.closed_ms.is_none());
        let alive = self.processes.iter().filter(|p| p.stopped_ms.is_none());
        let clamp = |bytes: u64| u32::try_from(bytes).unwrap_or(u32::MAX);
        let history = self.totals.iter();
        let minute = history.map(|&(down, up)| (clamp(down), clamp(up)));
        Event::MonitorStatus {
            level: self.coverage.level,
            reason: self.coverage.reason,
            lost_events: self.lost_events,
            usage_damaged: self.usage_damaged,
            down_rate: self.total(|(down, _)| *down),
            up_rate: self.total(|(_, up)| *up),
            minute: minute.collect(),
            top: self.top(),
            tunnel: self.has_tunnel,
            processes: alive.count() as u32,
            connections: open_flows.count() as u32,
            ports: open_ports.count() as u32,
        }
    }

    /// Average of the last two readings, like that of each process.
    fn total(&self, side: impl Fn(&(u64, u64)) -> u64) -> Option<u64> {
        let last = self.totals.iter().rev().take(2);
        let count = last.len() as u64;
        let sum: u64 = last.map(side).sum();
        sum.checked_div(count)
    }

    /// With a VPN only what is inside the tunnel counts; otherwise the VPN itself would always win.
    fn top(&self) -> Option<TopProcess> {
        let mut rates: HashMap<&str, u64> = HashMap::new();
        let counted = |process: &&Process| !self.usage.ignored.contains(&process.full_name());
        for process in self.processes.iter().filter(counted) {
            let (down, up) = match self.tunnel_seen {
                true => process.tunnel_rates(),
                false => process.rates(),
            };
            *rates.entry(&process.info.name).or_default() += down + up;
        }
        // On a tie, always the same one.
        let (name, rate) = rates.into_iter().max_by_key(|&(name, rate)| (rate, name))?;
        (rate > 0).then(|| TopProcess {
            name: name.into(),
            rate,
        })
    }

    pub fn network(&self) -> Event {
        Event::Network(Box::new(self.network.clone()))
    }

    /// The TCP ports that can be reached from this machine as 127.0.0.1, and whose they are.
    pub fn local_ports(&self) -> BTreeMap<u16, Option<ProcessKey>> {
        let reachable = |port: &&Listener| {
            let ip = port.local.ip();
            let open = port.closed_ms.is_none() && port.proto == Proto::Tcp;
            open && (ip.is_unspecified() || ip == IpAddr::from([127, 0, 0, 1]))
        };
        let ports = self.flows.listening().iter().filter(reachable);
        ports.map(|port| (port.local.port(), port.owner)).collect()
    }

    pub fn local_proxy(
        &self,
        port: u16,
        process: Option<ProcessKey>,
        speaks: Vec<ProxyProtocol>,
    ) -> LocalProxy {
        LocalProxy {
            port,
            process,
            process_name: self.name(process).map(Into::into),
            speaks,
        }
    }

    /// The ends of a connection that can be closed: over TCP and IPv4, and still open.
    pub fn closable(&self, id: u64) -> Option<(SocketAddrV4, SocketAddrV4)> {
        let flow = self.flows.iter().find(|flow| flow.id == id)?;
        let open = flow.closed_ms.is_none() && flow.proto == Proto::Tcp;
        match (flow.local, flow.remote) {
            (SocketAddr::V4(local), SocketAddr::V4(remote)) if open => Some((local, remote)),
            _ => None,
        }
    }

    /// The programs that hold a port, by name. `None`: nobody.
    pub fn holders(&self, proto: Proto, port: u16) -> Option<Vec<String>> {
        let listeners = self.flows.listening().iter();
        let listeners = listeners
            .filter(|held| held.closed_ms.is_none())
            .map(|held| (held.proto, held.local, held.owner));
        // An outgoing connection also takes its local port, for as long as it lasts.
        let flows = self.flows.iter().filter(|flow| flow.closed_ms.is_none());
        let flows = flows.map(|flow| (flow.proto, flow.local, flow.owner));
        let holds = |(of, local, _): &(Proto, SocketAddr, Option<ProcessKey>)| {
            *of == proto && local.port() == port
        };
        let mut held = false;
        let mut names = BTreeSet::new();
        for (_, _, owner) in listeners.chain(flows).filter(holds) {
            held = true;
            if let Some(name) = self.name(owner) {
                let services = self.services(owner);
                names.insert(match services.is_empty() {
                    true => name.into(),
                    false => format!("{name} ({})", services.join(", ")),
                });
            }
        }
        held.then(|| names.into_iter().collect())
    }

    pub fn query(&self, query: &Query, now_ms: u64) -> Event {
        let event = match query.view {
            View::Processes => {
                self.select_processes(query, now_ms)
                    .map(|(table, items)| Event::ProcessRows {
                        total: items.len() as u32,
                        offset: query.offset,
                        rows: table.rows(view::page(&items, query)),
                    })
            }
            View::Connections => {
                self.select_flows(query, now_ms)
                    .map(|(table, items)| Event::ConnectionRows {
                        total: items.len() as u32,
                        offset: query.offset,
                        rows: table.rows(view::page(&items, query)),
                    })
            }
            View::Ports => self
                .select_ports(query, now_ms)
                .map(|(table, items)| Event::PortRows {
                    total: items.len() as u32,
                    offset: query.offset,
                    rows: table.rows(view::page(&items, query)),
                }),
            View::Usage => {
                view::select(&UsageTable, self.usage.rows(self.today), query).map(|items| {
                    Event::UsageRows {
                        total: items.len() as u32,
                        offset: query.offset,
                        rows: view::page(&items, query).to_vec(),
                    }
                })
            }
            View::Alerts => self.select_alerts(query).map(|items| Event::AlertRows {
                total: items.len() as u32,
                offset: query.offset,
                rows: view::page(&items, query).to_vec(),
            }),
            View::Packets | View::History | View::Firewall | View::Network => {
                Err(not_here(query.view))
            }
        };
        event.unwrap_or_else(|error| error)
    }

    pub fn detail(&self, key: ProcessKey, now_ms: u64) -> Event {
        let Some(process) = self.processes.get(key) else {
            return Event::Error {
                code: ErrorCode::NotFound,
                message: "the process no longer exists".into(),
            };
        };
        let (down, up) = process.history();
        Event::ProcessDetail {
            process: Box::new(ProcessTable::new(self, now_ms).row(&(process, 0))),
            command_line: process.info.command_line.clone(),
            loopback_bytes: self.measured(process.loopback_bytes),
            down,
            up,
        }
    }

    /// Everything matching the query, and how many rows there are. No command line:
    /// it often contains passwords and the file gets shared.
    pub fn csv(&self, query: &Query, separator: char, now_ms: u64) -> Result<(String, u32), Event> {
        Ok(match query.view {
            View::Processes => {
                let (table, items) = self.select_processes(query, now_ms)?;
                (view::csv(&table, &items, separator), items.len() as u32)
            }
            View::Connections => {
                let (table, items) = self.select_flows(query, now_ms)?;
                (view::csv(&table, &items, separator), items.len() as u32)
            }
            View::Ports => {
                let (table, items) = self.select_ports(query, now_ms)?;
                (view::csv(&table, &items, separator), items.len() as u32)
            }
            View::Usage => {
                let items = view::select(&UsageTable, self.usage.rows(self.today), query)?;
                let csv = view::csv(&UsageTable, &items, separator);
                (csv, items.len() as u32)
            }
            View::Alerts => {
                let items = self.select_alerts(query)?;
                let csv = view::csv(&alert_table(query), &items, separator);
                (csv, items.len() as u32)
            }
            View::Packets | View::History | View::Firewall | View::Network => {
                return Err(not_here(query.view));
            }
        })
    }

    #[allow(clippy::type_complexity)]
    fn select_processes(
        &self,
        query: &Query,
        now_ms: u64,
    ) -> Result<(ProcessTable<'_>, Vec<(&Process, u16)>), Event> {
        let table = ProcessTable::new(self, now_ms);
        let flat = query.sort.is_some() || !query.filter.trim().is_empty();
        let tree = self.processes.tree(now_ms).into_iter();
        let mut items: Vec<_> = tree
            .filter_map(|(key, depth)| Some((self.processes.get(key)?, depth)))
            .collect();
        if query.active {
            // From the bottom up, so that by the time a parent is reached it is known whether
            // it is needed: it is the first one less deep than the last one kept.
            let mut last = 0;
            items.reverse();
            items.retain(|(process, depth)| {
                let kept = table.uses_network(process) || (!flat && *depth < last);
                if kept {
                    last = *depth;
                }
                kept
            });
            items.reverse();
        }
        if flat {
            items.iter_mut().for_each(|(_, depth)| *depth = 0);
        }
        let items = view::select(&table, items, query)?;
        Ok((table, items))
    }

    fn select_flows(
        &self,
        query: &Query,
        now_ms: u64,
    ) -> Result<(FlowTable<'_>, Vec<&Flow>), Event> {
        let table = FlowTable {
            monitor: self,
            now_ms,
            atlas: self.places.atlas(),
            spanish: query.spanish,
        };
        let wanted = |flow: &&Flow| {
            (query.process.is_none() || flow.owner == query.process)
                && query.reach.is_none_or(|wanted| reach(flow) == wanted)
        };
        let mut items: Vec<_> = self.flows.iter().filter(wanted).collect();
        items.sort_unstable_by_key(|flow| flow.id);
        let items = view::select(&table, items, query)?;
        Ok((table, items))
    }

    fn select_ports(
        &self,
        query: &Query,
        now_ms: u64,
    ) -> Result<(PortTable<'_>, Vec<Port>), Event> {
        let table = PortTable {
            monitor: self,
            now_ms,
        };
        let mut items = self.ports();
        items.retain(|port| query.process.is_none() || port.owner == query.process);
        let items = view::select(&table, items, query)?;
        Ok((table, items))
    }

    fn select_alerts(&self, query: &Query) -> Result<Vec<Alert>, Event> {
        let mut rows = self.watched()?.rows();
        rows.retain(|alert| query.severity.is_none_or(|only| severity(alert) == only));
        view::select(&alert_table(query), rows, query)
    }

    /// What listens, by port: one for each protocol and program.
    fn ports(&self) -> Vec<Port> {
        let mut all: BTreeMap<_, Vec<&Listener>> = BTreeMap::new();
        for held in self.flows.listening() {
            let key = (held.local.port(), held.proto, held.owner);
            all.entry(key).or_default().push(held);
        }
        let port = |((number, proto, owner), mut held): (_, Vec<&Listener>)| {
            // As long as one address is open, the closed ones no longer matter.
            if held.iter().any(|one| one.closed_ms.is_none()) {
                held.retain(|one| one.closed_ms.is_none());
            }
            let addresses: BTreeSet<_> = held.iter().map(|one| one.local.ip()).collect();
            let first = held.iter().map(|one| one.first_seen_ms).min();
            Port {
                number,
                proto,
                owner,
                addresses: addresses.into_iter().collect(),
                first_seen_ms: first.unwrap_or_default(),
                closed_ms: held.iter().filter_map(|one| one.closed_ms).max(),
            }
        };
        all.into_iter().map(port).collect()
    }

    /// Without ETW bytes are not measured: it says unknown, not zero.
    fn measured(&self, value: u64) -> Option<u64> {
        (self.coverage.level == Level::Full).then_some(value)
    }

    fn name(&self, owner: Option<ProcessKey>) -> Option<&str> {
        Some(self.processes.get(owner?)?.info.name.as_str())
    }

    fn path(&self, owner: Option<ProcessKey>) -> Option<String> {
        self.processes.get(owner?)?.info.path.clone()
    }

    fn name_cell(&self, owner: Option<ProcessKey>) -> Option<Cell> {
        Some(Cell::Text(self.processes.get(owner?)?.full_name()))
    }

    fn services(&self, owner: Option<ProcessKey>) -> &[String] {
        let process = owner.and_then(|owner| self.processes.get(owner));
        process.map_or(&[], |process| &process.services)
    }

    /// `None`: it was there before Ackwatch and the system does not say since when.
    fn since(&self, flow: &Flow) -> Option<u64> {
        let seen_opening = self
            .first_sockets_ms
            .is_some_and(|first| flow.first_seen_ms > first);
        flow.opened_ms
            .or(seen_opening.then_some(flow.first_seen_ms))
    }

    fn signature(&self, process: &Process) -> Signature {
        let known = |status| Signature {
            status,
            signer: None,
        };
        match &process.info.path {
            Some(path) => match self.signatures.get(path) {
                Some(signature) => signature.clone(),
                None => known(SignatureStatus::Pending),
            },
            None => known(SignatureStatus::Unknown),
        }
    }
}

fn alert_table(query: &Query) -> AlertTable {
    AlertTable {
        spanish: query.spanish,
    }
}

/// Neither the firewall nor the packets are the monitor's business, and the network has no rows.
fn not_here(view: View) -> Event {
    match view {
        View::Network => Event::Error {
            code: ErrorCode::BadRequest,
            message: "this view has no rows".into(),
        },
        _ => Event::Error {
            code: ErrorCode::Unavailable,
            message: "not running".into(),
        },
    }
}

fn state(first_ms: u64, closed_ms: Option<u64>, baseline: Option<u64>, now_ms: u64) -> RowState {
    let after_start = baseline.is_some_and(|baseline| first_ms > baseline);
    if closed_ms.is_some() {
        RowState::Closed
    } else if after_start && now_ms.saturating_sub(first_ms) <= CLOSED_VISIBLE_MS {
        RowState::New
    } else {
        RowState::Normal
    }
}

pub(crate) fn endpoint(address: SocketAddr) -> Endpoint {
    Endpoint {
        ip: address.ip().to_string(),
        port: address.port(),
    }
}

struct Port {
    number: u16,
    proto: Proto,
    owner: Option<ProcessKey>,
    addresses: Vec<IpAddr>,
    first_seen_ms: u64,
    closed_ms: Option<u64>,
}

fn reach(flow: &Flow) -> Reach {
    match flow.scope {
        Scope::Loopback => Reach::Machine,
        _ if near(flow.remote.ip()) => Reach::Lan,
        _ => Reach::Internet,
    }
}

struct ProcessTable<'a> {
    monitor: &'a Monitor,
    now_ms: u64,
    /// Open connections and ports of each process.
    counts: HashMap<ProcessKey, (u32, u32)>,
}

impl<'a> ProcessTable<'a> {
    fn new(monitor: &'a Monitor, now_ms: u64) -> Self {
        let mut counts: HashMap<_, (u32, u32)> = HashMap::new();
        for flow in monitor.flows.iter().filter(|flow| flow.closed_ms.is_none()) {
            if let Some(owner) = flow.owner {
                counts.entry(owner).or_default().0 += 1;
            }
        }
        let ports = monitor.ports();
        for port in ports.iter().filter(|port| port.closed_ms.is_none()) {
            if let Some(owner) = port.owner {
                counts.entry(owner).or_default().1 += 1;
            }
        }
        Self {
            monitor,
            now_ms,
            counts,
        }
    }

    fn counts(&self, process: &Process) -> (u32, u32) {
        self.counts.get(&process.key).copied().unwrap_or_default()
    }

    fn uses_network(&self, process: &Process) -> bool {
        let bytes = process.down_bytes + process.up_bytes + process.loopback_bytes;
        self.counts(process) != (0, 0) || bytes > 0
    }

    fn rows(&self, items: &[(&Process, u16)]) -> Vec<ProcessRow> {
        items.iter().map(|item| self.row(item)).collect()
    }

    fn row(&self, &(process, depth): &(&Process, u16)) -> ProcessRow {
        let monitor = self.monitor;
        let (down_rate, up_rate) = process.rates();
        let (connections, ports) = self.counts(process);
        let full = monitor.coverage.level == Level::Full;
        ProcessRow {
            key: process.key,
            depth,
            name: process.info.name.clone(),
            path: process.info.path.clone(),
            user: process.info.user.clone(),
            services: process.services.clone(),
            signature: monitor.signature(process),
            state: state(
                process.first_seen_ms,
                process.stopped_ms,
                monitor.first_processes_ms,
                self.now_ms,
            ),
            down_rate: monitor.measured(down_rate),
            up_rate: monitor.measured(up_rate),
            down_bytes: monitor.measured(process.down_bytes),
            up_bytes: monitor.measured(process.up_bytes),
            connections,
            ports,
            spark: if full { process.spark() } else { Vec::new() },
        }
    }
}

impl<'a> Table for ProcessTable<'a> {
    type Item = (&'a Process, u16);
    const COLUMNS: &'static [Column] = &[
        Column::Name,
        Column::Pid,
        Column::User,
        Column::Signature,
        Column::DownRate,
        Column::UpRate,
        Column::Recent,
        Column::DownBytes,
        Column::UpBytes,
        Column::Connections,
        Column::Ports,
    ];

    fn cell(&self, (process, _): &Self::Item, column: Column) -> Option<Cell> {
        let measured = |value| self.monitor.measured(value).map(Cell::Number);
        match column {
            Column::Name => self.monitor.name_cell(Some(process.key)),
            Column::Pid => Some(Cell::Number(process.key.pid.into())),
            Column::User => process.info.user.as_deref().map(Cell::text),
            Column::Signature => Some(Cell::label(self.monitor.signature(process).status)),
            Column::DownRate => measured(process.rates().0),
            Column::UpRate => measured(process.rates().1),
            Column::Recent => measured(process.spark().into_iter().map(u64::from).sum()),
            Column::DownBytes => measured(process.down_bytes),
            Column::UpBytes => measured(process.up_bytes),
            Column::Connections => Some(Cell::Number(self.counts(process).0.into())),
            Column::Ports => Some(Cell::Number(self.counts(process).1.into())),
            _ => None,
        }
    }

    fn haystack(&self, (process, _): &Self::Item) -> String {
        let info = &process.info;
        format!(
            "{}\n{}\n{}\n{}\n{}",
            info.name,
            info.pid,
            info.path.as_deref().unwrap_or_default(),
            info.user.as_deref().unwrap_or_default(),
            process.services.join("\n")
        )
    }

    fn tie(&self, (process, _): &Self::Item) -> u64 {
        process.key.pid.into()
    }
}

struct FlowTable<'a> {
    monitor: &'a Monitor,
    now_ms: u64,
    atlas: Arc<Atlas>,
    /// For the names of the countries.
    spanish: bool,
}

impl FlowTable<'_> {
    fn rows(&self, items: &[&Flow]) -> Vec<ConnectionRow> {
        let row = |flow: &&Flow| ConnectionRow {
            id: flow.id,
            process: flow.owner,
            process_name: self.monitor.name(flow.owner).map(Into::into),
            path: self.monitor.path(flow.owner),
            services: self.monitor.services(flow.owner).to_vec(),
            proto: flow.proto,
            local: endpoint(flow.local),
            remote: endpoint(flow.remote),
            place: self.atlas.of(flow.remote.ip()),
            host: flow.host.clone(),
            tcp_state: flow.tcp_state,
            state: state(
                flow.first_seen_ms,
                flow.closed_ms,
                self.monitor.first_sockets_ms,
                self.now_ms,
            ),
            scope: flow.scope,
            since_ms: self.monitor.since(flow),
            down_bytes: self.monitor.measured(flow.down_bytes),
            up_bytes: self.monitor.measured(flow.up_bytes),
            rtt_us: flow.stats.and_then(|stats| stats.rtt_us),
            retransmits: flow.stats.map(|stats| stats.retransmits),
        };
        items.iter().map(row).collect()
    }
}

impl<'a> Table for FlowTable<'a> {
    type Item = &'a Flow;
    const COLUMNS: &'static [Column] = &[
        Column::Name,
        Column::Pid,
        Column::Proto,
        Column::Local,
        Column::Remote,
        Column::Host,
        Column::Country,
        Column::Owner,
        Column::Listed,
        Column::State,
        Column::DownBytes,
        Column::UpBytes,
        Column::Rtt,
        Column::Retransmits,
        Column::Age,
    ];

    fn cell(&self, flow: &Self::Item, column: Column) -> Option<Cell> {
        let measured = |value| self.monitor.measured(value).map(Cell::Number);
        match column {
            Column::Name => self.monitor.name_cell(flow.owner),
            Column::Pid => flow.owner.map(|owner| Cell::Number(owner.pid.into())),
            Column::Proto => Some(Cell::label(flow.proto)),
            Column::Local => Some(Cell::Address(flow.local)),
            Column::Remote => Some(Cell::Address(flow.remote)),
            Column::Host => flow.host.as_ref().map(|host| Cell::text(&host.name)),
            Column::Country | Column::Owner | Column::Listed => view::place(
                self.atlas.of(flow.remote.ip()).as_ref(),
                column,
                self.spanish,
            ),
            Column::State => flow.tcp_state.map(Cell::label),
            Column::DownBytes => measured(flow.down_bytes),
            Column::UpBytes => measured(flow.up_bytes),
            Column::Rtt => Some(Cell::Number(flow.stats?.rtt_us?.into())),
            Column::Retransmits => Some(Cell::Number(flow.stats?.retransmits.into())),
            Column::Age => {
                let since = self.monitor.since(flow)?;
                Some(Cell::Number(self.now_ms.saturating_sub(since) / 1_000))
            }
            _ => None,
        }
    }

    fn haystack(&self, flow: &Self::Item) -> String {
        let mut text = owned_haystack(
            self.monitor,
            flow.owner,
            flow.proto,
            &[flow.local, flow.remote],
        );
        if let Some(host) = &flow.host {
            text += &format!("\n{}", host.name);
        }
        for column in [Column::Country, Column::Owner] {
            if let Some(Cell::Text(name)) = self.cell(flow, column) {
                text += &format!("\n{name}");
            }
        }
        text
    }

    fn tie(&self, flow: &Self::Item) -> u64 {
        flow.id
    }
}

struct PortTable<'a> {
    monitor: &'a Monitor,
    now_ms: u64,
}

impl PortTable<'_> {
    fn rows(&self, items: &[Port]) -> Vec<PortRow> {
        let row = |port: &Port| PortRow {
            process: port.owner,
            process_name: self.monitor.name(port.owner).map(Into::into),
            path: self.monitor.path(port.owner),
            services: self.monitor.services(port.owner).to_vec(),
            proto: port.proto,
            addresses: port.addresses.iter().map(IpAddr::to_string).collect(),
            port: port.number,
            exposure: self.monitor.exposure(port),
            state: state(
                port.first_seen_ms,
                port.closed_ms,
                self.monitor.first_sockets_ms,
                self.now_ms,
            ),
        };
        items.iter().map(row).collect()
    }
}

impl Table for PortTable<'_> {
    type Item = Port;
    const COLUMNS: &'static [Column] = &[
        Column::Port,
        Column::Proto,
        Column::Address,
        Column::Exposure,
        Column::Name,
        Column::Pid,
    ];

    fn cell(&self, port: &Self::Item, column: Column) -> Option<Cell> {
        match column {
            Column::Port => Some(Cell::Number(port.number.into())),
            Column::Proto => Some(Cell::label(port.proto)),
            Column::Address => {
                let texts: Vec<_> = port.addresses.iter().map(IpAddr::to_string).collect();
                Some(Cell::Text(texts.join(", ")))
            }
            Column::Exposure => Some(Cell::label(self.monitor.exposure(port))),
            Column::Name => self.monitor.name_cell(port.owner),
            Column::Pid => port.owner.map(|owner| Cell::Number(owner.pid.into())),
            _ => None,
        }
    }

    fn haystack(&self, port: &Self::Item) -> String {
        let ends = port.addresses.iter();
        let ends: Vec<_> = ends.map(|&ip| SocketAddr::new(ip, port.number)).collect();
        owned_haystack(self.monitor, port.owner, port.proto, &ends)
    }

    fn tie(&self, port: &Self::Item) -> u64 {
        port.number.into()
    }
}

struct UsageTable;

impl Table for UsageTable {
    type Item = UsageRow;
    const COLUMNS: &'static [Column] = &[
        Column::Name,
        Column::Today,
        Column::Total,
        Column::DownBytes,
        Column::UpBytes,
        Column::Quota,
        Column::Path,
    ];

    fn cell(&self, row: &Self::Item, column: Column) -> Option<Cell> {
        match column {
            Column::Name => Some(Cell::text(&row.name)),
            Column::Path => row.path.as_deref().map(Cell::text),
            _ if row.ignored => None,
            Column::Quota => row.quota.map(|quota| Cell::Number(quota.bytes)),
            Column::Today => row.today.map(Cell::Number),
            Column::Total => Some(Cell::Number(row.total)),
            Column::DownBytes => Some(Cell::Number(row.down_bytes)),
            Column::UpBytes => Some(Cell::Number(row.up_bytes)),
            _ => None,
        }
    }

    fn haystack(&self, row: &Self::Item) -> String {
        format!("{}\n{}", row.name, row.path.as_deref().unwrap_or_default())
    }

    /// They already come by name, and sorting does not move equal ones.
    fn tie(&self, _: &Self::Item) -> u64 {
        0
    }
}

fn owned_haystack(
    monitor: &Monitor,
    owner: Option<ProcessKey>,
    proto: Proto,
    ends: &[SocketAddr],
) -> String {
    let mut text = match proto {
        Proto::Tcp => String::from("tcp"),
        Proto::Udp => String::from("udp"),
    };
    if let Some(process) = owner.and_then(|owner| monitor.processes.get(owner)) {
        let services = process.services.join("\n");
        text += &format!("\n{}\n{}\n{services}", process.info.name, process.key.pid);
    }
    for end in ends {
        text += &format!("\n{end}");
    }
    text
}
