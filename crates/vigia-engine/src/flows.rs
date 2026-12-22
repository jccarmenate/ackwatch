//! Tabla de flujos: quién habla con quién y cuánto.

use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    net::{IpAddr, SocketAddr},
};

use vigia_protocol::{ProcessKey, Proto, Scope, TcpState};

use crate::system::{Adapter, Socket, TcpStats};

/// Lo cerrado sigue a la vista este tiempo, para que se vea irse.
pub const CLOSED_VISIBLE_MS: u64 = 2_000;
pub const MAX_FLOWS: usize = 65_536;
const UDP_IDLE_MS: u64 = 30_000;
/// Margen antes de cerrar un TCP que no está en la tabla: ETW puede ir por delante.
const TABLE_LAG_MS: u64 = 1_000;

type Key = (Proto, SocketAddr, SocketAddr);

#[derive(Debug, Clone)]
pub struct Flow {
    pub id: u64,
    pub proto: Proto,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub owner: Option<ProcessKey>,
    pub tcp_state: Option<TcpState>,
    pub scope: Scope,
    pub first_seen_ms: u64,
    /// Último tráfico. Estar en la tabla del sistema no cuenta.
    pub last_seen_ms: u64,
    pub closed_ms: Option<u64>,
    pub down_bytes: u64,
    pub up_bytes: u64,
    pub stats: Option<TcpStats>,
}

/// Un puerto que espera: TCP en escucha o socket UDP abierto.
#[derive(Debug, Clone)]
pub struct Listener {
    pub proto: Proto,
    pub local: SocketAddr,
    pub owner: Option<ProcessKey>,
    pub first_seen_ms: u64,
    pub closed_ms: Option<u64>,
}

#[derive(Default)]
pub struct Flows {
    flows: HashMap<Key, Flow>,
    listeners: Vec<Listener>,
    tunnels: HashSet<IpAddr>,
    next_id: u64,
}

impl Flows {
    /// Apunta tráfico. `bytes` es 0 al abrir una conexión.
    #[allow(clippy::too_many_arguments)] // son los campos del evento
    pub fn traffic(
        &mut self,
        proto: Proto,
        local: SocketAddr,
        remote: SocketAddr,
        owner: Option<ProcessKey>,
        received: bool,
        bytes: u32,
        now_ms: u64,
    ) -> Scope {
        let flow = self.entry(proto, local, remote, now_ms);
        flow.last_seen_ms = now_ms;
        if proto == Proto::Udp {
            flow.closed_ms = None; // solo estaba callado
        }
        flow.owner = owner.or(flow.owner);
        if received {
            flow.down_bytes += u64::from(bytes);
        } else {
            flow.up_bytes += u64::from(bytes);
        }
        flow.scope
    }

    pub fn close(&mut self, local: SocketAddr, remote: SocketAddr, now_ms: u64) {
        let key = (Proto::Tcp, canonical(local), canonical(remote));
        if let Some(flow) = self.flows.get_mut(&key) {
            flow.closed_ms.get_or_insert(now_ms);
        }
    }

    /// Contrasta con la tabla del sistema: añade lo que falta y cierra lo que ya no está.
    pub fn reconcile(
        &mut self,
        sockets: &[Socket],
        owner_of: impl Fn(u32) -> Option<ProcessKey>,
        now_ms: u64,
    ) {
        let mut open = HashSet::with_capacity(sockets.len());
        let mut waiting = HashSet::new();
        for socket in sockets {
            let owner = socket.pid.and_then(&owner_of);
            let Some(remote) = socket.remote else {
                waiting.insert((socket.proto, canonical(socket.local), owner));
                continue;
            };
            let flow = self.entry(socket.proto, socket.local, remote, now_ms);
            flow.owner = owner.or(flow.owner);
            flow.tcp_state = socket.state;
            flow.closed_ms = None;
            open.insert((flow.proto, flow.local, flow.remote));
        }
        for (key, flow) in &mut self.flows {
            let stale = now_ms.saturating_sub(flow.last_seen_ms) > TABLE_LAG_MS;
            if flow.proto == Proto::Tcp && stale && !open.contains(key) {
                flow.closed_ms.get_or_insert(now_ms);
            }
        }

        for listener in &mut self.listeners {
            if waiting.remove(&(listener.proto, listener.local, listener.owner)) {
                listener.closed_ms = None;
            } else {
                listener.closed_ms.get_or_insert(now_ms);
            }
        }
        let new = waiting.into_iter().map(|(proto, local, owner)| Listener {
            proto,
            local,
            owner,
            first_seen_ms: now_ms,
            closed_ms: None,
        });
        self.listeners.extend(new);
    }

    pub fn set_stats(&mut self, local: SocketAddr, remote: SocketAddr, stats: Option<TcpStats>) {
        let key = (Proto::Tcp, canonical(local), canonical(remote));
        if let Some(flow) = self.flows.get_mut(&key) {
            flow.stats = stats.or(flow.stats);
        }
    }

    pub fn set_adapters(&mut self, adapters: &[Adapter]) {
        self.tunnels = adapters
            .iter()
            .filter(|adapter| adapter.tunnel)
            .flat_map(|adapter| &adapter.addresses)
            .map(IpAddr::to_canonical)
            .collect();
        for flow in self.flows.values_mut() {
            flow.scope = scope(&self.tunnels, flow.local, flow.remote);
        }
    }

    pub fn expire(&mut self, now_ms: u64) {
        let gone = |closed_ms: Option<u64>| {
            closed_ms.is_some_and(|at| now_ms.saturating_sub(at) > CLOSED_VISIBLE_MS)
        };
        self.flows.retain(|_, flow| {
            let idle = now_ms.saturating_sub(flow.last_seen_ms) > UDP_IDLE_MS;
            if flow.proto == Proto::Udp && idle {
                flow.closed_ms.get_or_insert(now_ms);
            }
            !gone(flow.closed_ms)
        });
        self.listeners.retain(|listener| !gone(listener.closed_ms));
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = &Flow> {
        self.flows.values()
    }

    pub fn listening(&self) -> &[Listener] {
        &self.listeners
    }

    fn entry(
        &mut self,
        proto: Proto,
        local: SocketAddr,
        remote: SocketAddr,
        now: u64,
    ) -> &mut Flow {
        let (local, remote) = (canonical(local), canonical(remote));
        let key = (proto, local, remote);
        if self.flows.len() >= MAX_FLOWS && !self.flows.contains_key(&key) {
            self.make_room();
        }
        match self.flows.entry(key) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                self.next_id += 1;
                entry.insert(Flow {
                    id: self.next_id,
                    proto,
                    local,
                    remote,
                    owner: None,
                    tcp_state: None,
                    scope: scope(&self.tunnels, local, remote),
                    first_seen_ms: now,
                    last_seen_ms: now,
                    closed_ms: None,
                    down_bytes: 0,
                    up_bytes: 0,
                    stats: None,
                })
            }
        }
    }

    /// Quita de golpe un 10 %, para no recorrer la tabla en cada alta de una avalancha.
    /// Primero lo cerrado, luego UDP y, dentro de cada grupo, lo más antiguo.
    fn make_room(&mut self) {
        let mut ranked: Vec<_> = self
            .flows
            .iter()
            .map(|(key, flow)| {
                let open = flow.closed_ms.is_none();
                (
                    (open, flow.proto == Proto::Tcp, flow.last_seen_ms, flow.id),
                    *key,
                )
            })
            .collect();
        let cut = MAX_FLOWS / 10;
        ranked.select_nth_unstable_by_key(cut, |(rank, _)| *rank);
        for (_, key) in &ranked[..cut] {
            self.flows.remove(key);
        }
    }
}

fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

fn scope(tunnels: &HashSet<IpAddr>, local: SocketAddr, remote: SocketAddr) -> Scope {
    // Hablar con la propia dirección tampoco sale del equipo.
    if remote.ip().is_loopback() || remote.ip() == local.ip() {
        Scope::Loopback
    } else if tunnels.contains(&local.ip()) {
        Scope::Tunnel
    } else {
        Scope::Network
    }
}
