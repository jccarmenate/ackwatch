//! El estado del monitor en vivo. Sin hilos ni reloj: todo entra por parámetros.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::SocketAddr,
};

use vigia_protocol::{
    Column, ConnectionRow, Endpoint, ErrorCode, Event, Exposure, Level, PortRow, ProcessKey,
    ProcessRow, Proto, Query, RowState, Scope, Signature, SignatureStatus, TcpState, TopProcess,
    View,
};

use crate::{
    flows::{CLOSED_VISIBLE_MS, Flow, Flows, Listener},
    processes::{Process, Processes},
    system::{Adapter, Counters, Coverage, ProcessInfo, Socket, SourceEvent, TcpStats},
    view::{self, Cell, Table},
};

pub struct Monitor {
    coverage: Coverage,
    flows: Flows,
    processes: Processes,
    /// Última lectura de los adaptadores y cuándo se hizo.
    counters: Option<(Counters, u64)>,
    /// Bajada y subida por segundo entre las últimas lecturas, la más antigua primero.
    totals: VecDeque<(u64, u64)>,
    has_tunnel: bool,
    /// El túnel avisa de lo que pasa dentro. Los del núcleo no lo hacen.
    tunnel_seen: bool,
    lost_events: u64,
    /// Cuándo se hizo la primera foto: lo que ya estaba en ella no es nuevo.
    first_processes_ms: Option<u64>,
    first_sockets_ms: Option<u64>,
    signatures: HashMap<String, Signature>,
    pending_paths: HashSet<String>,
    /// Último flujo consultado por `stats_targets`.
    stats_cursor: u64,
}

// Lo que el hilo le va dando.
impl Monitor {
    pub fn new(coverage: Coverage) -> Self {
        Self {
            coverage,
            flows: Flows::default(),
            processes: Processes::default(),
            counters: None,
            totals: VecDeque::new(),
            has_tunnel: false,
            tunnel_seen: false,
            lost_events: 0,
            first_processes_ms: None,
            first_sockets_ms: None,
            signatures: HashMap::new(),
            pending_paths: HashSet::new(),
            stats_cursor: 0,
        }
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
                if let Some(owner) = owner {
                    self.processes.traffic(owner, scope, received, bytes);
                }
            }
            SourceEvent::TcpClosed { local, remote } => self.flows.close(local, remote, now_ms),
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
    }

    /// Hay conexiones de procesos que no se conocen: toca volver a pedir la lista.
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

    pub fn set_adapters(&mut self, adapters: &[Adapter]) {
        self.has_tunnel = adapters.iter().any(|adapter| adapter.tunnel);
        self.tunnel_seen &= self.has_tunnel;
        self.flows.set_adapters(adapters);
    }

    /// Sin adaptadores no se sabe la velocidad: repetir la última sería mentir.
    pub fn set_counters(&mut self, counters: Counters, now_ms: u64) {
        if counters.is_empty() {
            self.counters = None;
            self.totals.clear();
            return;
        }
        let Some((last, last_ms)) = self.counters.replace((counters.clone(), now_ms)) else {
            return;
        };
        // Adaptador por adaptador: uno que reaparece o se reinicia no es tráfico de ahora.
        let mut grown = (0, 0);
        for (id, (down, up)) in counters {
            if let Some(last) = last.get(&id) {
                grown.0 += down.saturating_sub(last.0);
                grown.1 += up.saturating_sub(last.1);
            }
        }
        let elapsed_ms = now_ms.saturating_sub(last_ms).max(1);
        let per_second = |bytes: u64| bytes.saturating_mul(1_000) / elapsed_ms;
        if self.totals.len() == 2 {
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

    pub fn set_signature(&mut self, path: &str, signature: Signature) {
        self.signatures.insert(path.into(), signature);
    }

    pub fn set_lost_events(&mut self, lost: u64) {
        self.lost_events = lost;
    }

    /// Conexiones a las que toca pedir RTT: por turnos, como mucho `max`.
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

    /// Programas cuya firma hay que comprobar. Cada uno se entrega una vez.
    pub fn take_pending_paths(&mut self) -> Vec<String> {
        self.pending_paths.drain().collect()
    }

    /// Cierra los segundos que hayan pasado y retira lo caducado.
    pub fn tick(&mut self, now_ms: u64) {
        self.processes.sample(now_ms);
        self.flows.expire(now_ms);
        let in_use: HashSet<_> = self.flows.iter().filter_map(|flow| flow.owner).collect();
        self.processes.expire(now_ms, |key| in_use.contains(&key));
    }

    /// Apunta el programa si el proceso es nuevo: su fichero pudo cambiar desde la última vez.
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

// Lo que pregunta la interfaz.
impl Monitor {
    pub fn status(&self) -> Event {
        let open_flows = self.flows.iter().filter(|flow| flow.closed_ms.is_none());
        let open_ports = self
            .flows
            .listening()
            .iter()
            .filter(|port| port.closed_ms.is_none());
        let alive = self.processes.iter().filter(|p| p.stopped_ms.is_none());
        Event::MonitorStatus {
            level: self.coverage.level,
            reason: self.coverage.reason,
            lost_events: self.lost_events,
            down_rate: self.total(|(down, _)| *down),
            up_rate: self.total(|(_, up)| *up),
            top: self.top(),
            tunnel: self.has_tunnel,
            processes: alive.count() as u32,
            connections: open_flows.count() as u32,
            ports: open_ports.count() as u32,
        }
    }

    /// Media de las dos últimas lecturas, como la de cada proceso.
    fn total(&self, side: impl Fn(&(u64, u64)) -> u64) -> Option<u64> {
        let count = self.totals.len() as u64;
        let sum: u64 = self.totals.iter().map(side).sum();
        sum.checked_div(count)
    }

    /// Con VPN solo cuenta lo de dentro del túnel; si no, ganaría siempre la propia VPN.
    fn top(&self) -> Option<TopProcess> {
        let mut rates: HashMap<&str, u64> = HashMap::new();
        for process in self.processes.iter() {
            let (down, up) = match self.tunnel_seen {
                true => process.tunnel_rates(),
                false => process.rates(),
            };
            *rates.entry(&process.info.name).or_default() += down + up;
        }
        // A igualdad, siempre el mismo.
        let (name, rate) = rates.into_iter().max_by_key(|&(name, rate)| (rate, name))?;
        (rate > 0).then(|| TopProcess {
            name: name.into(),
            rate,
        })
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
            View::Firewall => Err(not_here()),
        };
        event.unwrap_or_else(|error| error)
    }

    pub fn detail(&self, key: ProcessKey, now_ms: u64) -> Event {
        let Some(process) = self.processes.get(key) else {
            return Event::Error {
                code: ErrorCode::NotFound,
                message: "el proceso ya no existe".into(),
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

    /// Todo lo que cumple la consulta, y cuántas filas son. Sin línea de comandos:
    /// suele llevar contraseñas y el fichero se comparte.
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
            View::Firewall => return Err(not_here()),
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
        let items = tree
            .filter_map(|(key, depth)| {
                Some((self.processes.get(key)?, if flat { 0 } else { depth }))
            })
            .collect();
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
        };
        let wanted = |flow: &&Flow| query.process.is_none() || flow.owner == query.process;
        let mut items: Vec<_> = self.flows.iter().filter(wanted).collect();
        items.sort_unstable_by_key(|flow| flow.id);
        let items = view::select(&table, items, query)?;
        Ok((table, items))
    }

    fn select_ports(
        &self,
        query: &Query,
        now_ms: u64,
    ) -> Result<(PortTable<'_>, Vec<&Listener>), Event> {
        let table = PortTable {
            monitor: self,
            now_ms,
        };
        let wanted = |port: &&Listener| query.process.is_none() || port.owner == query.process;
        let mut items: Vec<_> = self.flows.listening().iter().filter(wanted).collect();
        items.sort_unstable_by_key(|port| (port.local.port(), port.proto, port.local, port.owner));
        let items = view::select(&table, items, query)?;
        Ok((table, items))
    }

    /// Sin ETW no se miden bytes: se dice que no se sabe, no que son cero.
    fn measured(&self, value: u64) -> Option<u64> {
        (self.coverage.level == Level::Full).then_some(value)
    }

    fn name(&self, owner: Option<ProcessKey>) -> Option<&str> {
        Some(self.processes.get(owner?)?.info.name.as_str())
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

/// El cortafuegos no es cosa del monitor.
fn not_here() -> Event {
    Event::Error {
        code: ErrorCode::Unavailable,
        message: "el cortafuegos no está en marcha".into(),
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

struct ProcessTable<'a> {
    monitor: &'a Monitor,
    now_ms: u64,
    /// Conexiones y puertos abiertos de cada proceso.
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
        for port in monitor
            .flows
            .listening()
            .iter()
            .filter(|port| port.closed_ms.is_none())
        {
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
        Column::DownBytes,
        Column::UpBytes,
        Column::Connections,
        Column::Ports,
    ];

    fn cell(&self, (process, _): &Self::Item, column: Column) -> Option<Cell> {
        let measured = |value| self.monitor.measured(value).map(Cell::Number);
        match column {
            Column::Name => Some(Cell::text(&process.info.name)),
            Column::Pid => Some(Cell::Number(process.key.pid.into())),
            Column::User => process.info.user.as_deref().map(Cell::text),
            Column::Signature => Some(Cell::label(self.monitor.signature(process).status)),
            Column::DownRate => measured(process.rates().0),
            Column::UpRate => measured(process.rates().1),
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
}

impl FlowTable<'_> {
    fn rows(&self, items: &[&Flow]) -> Vec<ConnectionRow> {
        let row = |flow: &&Flow| ConnectionRow {
            id: flow.id,
            process: flow.owner,
            process_name: self.monitor.name(flow.owner).map(Into::into),
            proto: flow.proto,
            local: endpoint(flow.local),
            remote: endpoint(flow.remote),
            tcp_state: flow.tcp_state,
            state: state(
                flow.first_seen_ms,
                flow.closed_ms,
                self.monitor.first_sockets_ms,
                self.now_ms,
            ),
            scope: flow.scope,
            first_seen_ms: flow.first_seen_ms,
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
            Column::Name => self.monitor.name(flow.owner).map(Cell::text),
            Column::Pid => flow.owner.map(|owner| Cell::Number(owner.pid.into())),
            Column::Proto => Some(Cell::label(flow.proto)),
            Column::Local => Some(Cell::Address(flow.local)),
            Column::Remote => Some(Cell::Address(flow.remote)),
            Column::State => flow.tcp_state.map(Cell::label),
            Column::DownBytes => measured(flow.down_bytes),
            Column::UpBytes => measured(flow.up_bytes),
            Column::Rtt => Some(Cell::Number(flow.stats?.rtt_us?.into())),
            Column::Retransmits => Some(Cell::Number(flow.stats?.retransmits.into())),
            Column::Age => Some(Cell::Number(
                self.now_ms.saturating_sub(flow.first_seen_ms) / 1_000,
            )),
            _ => None,
        }
    }

    fn haystack(&self, flow: &Self::Item) -> String {
        owned_haystack(
            self.monitor,
            flow.owner,
            flow.proto,
            &[flow.local, flow.remote],
        )
    }

    fn tie(&self, flow: &Self::Item) -> u64 {
        flow.id
    }
}

struct PortTable<'a> {
    monitor: &'a Monitor,
    now_ms: u64,
}

fn exposure(port: &Listener) -> Exposure {
    if port.local.ip().is_loopback() {
        Exposure::Local
    } else {
        Exposure::Exposed
    }
}

impl PortTable<'_> {
    fn rows(&self, items: &[&Listener]) -> Vec<PortRow> {
        let row = |port: &&Listener| PortRow {
            process: port.owner,
            process_name: self.monitor.name(port.owner).map(Into::into),
            proto: port.proto,
            address: port.local.ip().to_string(),
            port: port.local.port(),
            exposure: exposure(port),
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

impl<'a> Table for PortTable<'a> {
    type Item = &'a Listener;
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
            Column::Port => Some(Cell::Number(port.local.port().into())),
            Column::Proto => Some(Cell::label(port.proto)),
            Column::Address => Some(Cell::text(&port.local.ip().to_string())),
            Column::Exposure => Some(Cell::label(exposure(port))),
            Column::Name => self.monitor.name(port.owner).map(Cell::text),
            Column::Pid => port.owner.map(|owner| Cell::Number(owner.pid.into())),
            _ => None,
        }
    }

    fn haystack(&self, port: &Self::Item) -> String {
        owned_haystack(self.monitor, port.owner, port.proto, &[port.local])
    }

    fn tie(&self, port: &Self::Item) -> u64 {
        port.local.port().into()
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
        text += &format!("\n{}\n{}", process.info.name, process.key.pid);
    }
    for end in ends {
        text += &format!("\n{end}");
    }
    text
}
