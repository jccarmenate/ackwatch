//! Processes: who they are, who they descend from and how much they use the network.

use std::collections::{HashMap, HashSet};

use controller_protocol::{ProcessKey, Scope, goes_by_services};

use crate::{flows::CLOSED_VISIBLE_MS, history::History, system::ProcessInfo};

/// A finished process is remembered this long, in case its traffic arrives late.
const REMEMBERED_MS: u64 = 60_000;
/// Grace so as not to give up for dead one that started while the list was being made.
const LIST_LAG_MS: u64 = 1_000;

pub struct Process {
    pub key: ProcessKey,
    pub info: ProcessInfo,
    pub services: Vec<String>,
    pub first_seen_ms: u64,
    pub stopped_ms: Option<u64>,
    /// Not counting local traffic.
    pub down_bytes: u64,
    pub up_bytes: u64,
    pub loopback_bytes: u64,
    /// How much of it is already in the account of its application.
    counted: (u64, u64),
    history: History,
    /// The part that goes through a VPN.
    tunnel: History,
}

impl Process {
    /// Download and upload, in bytes per second.
    pub fn rates(&self) -> (u64, u64) {
        self.history.rates()
    }

    pub fn tunnel_rates(&self) -> (u64, u64) {
        self.tunnel.rates()
    }

    pub fn history(&self) -> (Vec<u32>, Vec<u32>) {
        self.history.series()
    }

    pub fn spark(&self) -> Vec<u32> {
        self.history.spark()
    }

    /// Received and sent since the last time this was asked.
    pub fn take_new(&mut self) -> (u64, u64) {
        let now = (self.down_bytes, self.up_bytes);
        let before = std::mem::replace(&mut self.counted, now);
        (now.0 - before.0, now.1 - before.1)
    }

    /// With its services, if they say more than its name.
    pub fn full_name(&self) -> String {
        let (name, services) = (&self.info.name, &self.services);
        match goes_by_services(name, services) {
            true => format!("{} ({name})", services.join(", ")),
            false => name.clone(),
        }
    }

    pub fn visible(&self, now_ms: u64) -> bool {
        self.stopped_ms
            .is_none_or(|at| now_ms.saturating_sub(at) <= CLOSED_VISIBLE_MS)
    }
}

#[derive(Default)]
pub struct Processes {
    all: HashMap<ProcessKey, Process>,
    /// The last one to use each PID, alive or not.
    latest: HashMap<u32, ProcessKey>,
    sampled_ms: Option<u64>,
}

impl Processes {
    /// Adds it. If it was already known, fills in what was missing.
    pub fn started(&mut self, info: ProcessInfo, now_ms: u64) {
        let key = ProcessKey {
            pid: info.pid,
            started_ms: info.started_ms,
        };
        if let Some(known) = self.all.get_mut(&key) {
            let known = &mut known.info;
            known.path = info.path.or(known.path.take());
            known.command_line = info.command_line.or(known.command_line.take());
            known.user = info.user.or(known.user.take());
            return;
        }
        let latest = self.latest.entry(key.pid).or_insert(key);
        *latest = key.max(*latest);
        let process = Process {
            key,
            info,
            services: Vec::new(),
            first_seen_ms: now_ms,
            stopped_ms: None,
            down_bytes: 0,
            up_bytes: 0,
            loopback_bytes: 0,
            counted: (0, 0),
            history: History::default(),
            tunnel: History::default(),
        };
        self.all.insert(key, process);
    }

    pub fn stopped(&mut self, pid: u32, started_ms: u64, now_ms: u64) {
        if let Some(process) = self.all.get_mut(&ProcessKey { pid, started_ms }) {
            process.stopped_ms.get_or_insert(now_ms);
        }
    }

    /// Compares with the full list: arrivals and departures nobody reported.
    pub fn reconcile(&mut self, all: Vec<ProcessInfo>, now_ms: u64) {
        let alive: HashSet<_> = all.iter().map(|info| (info.pid, info.started_ms)).collect();
        for process in self.all.values_mut() {
            let ProcessKey { pid, started_ms } = process.key;
            let recent = now_ms.saturating_sub(process.first_seen_ms) < LIST_LAG_MS;
            if !recent && !alive.contains(&(pid, started_ms)) {
                process.stopped_ms.get_or_insert(now_ms);
            }
        }
        for info in all {
            self.started(info, now_ms);
        }
    }

    /// The process of a PID: the live one or, if there is none, the last one that used it.
    pub fn current(&self, pid: u32) -> Option<ProcessKey> {
        self.latest.get(&pid).copied()
    }

    pub fn traffic(&mut self, key: ProcessKey, scope: Scope, received: bool, bytes: u32) {
        let Some(process) = self.all.get_mut(&key) else {
            return;
        };
        if scope == Scope::Loopback {
            process.loopback_bytes += u64::from(bytes);
            return;
        }
        if received {
            process.down_bytes += u64::from(bytes);
        } else {
            process.up_bytes += u64::from(bytes);
        }
        process.history.add(received, bytes);
        if scope == Scope::Tunnel {
            process.tunnel.add(received, bytes);
        }
    }

    /// Closes the whole seconds that have passed.
    pub fn sample(&mut self, now_ms: u64) {
        let last = *self.sampled_ms.get_or_insert(now_ms);
        let seconds = now_ms.saturating_sub(last) / 1_000;
        if seconds > 0 {
            self.sampled_ms = Some(last + seconds * 1_000);
            for process in self.all.values_mut() {
                process.history.close(seconds);
                process.tunnel.close(seconds);
            }
        }
    }

    pub fn expire(&mut self, now_ms: u64, in_use: impl Fn(ProcessKey) -> bool) {
        self.all.retain(|key, process| {
            let old = |at| now_ms.saturating_sub(at) > REMEMBERED_MS;
            !process.stopped_ms.is_some_and(old) || in_use(*key)
        });
        self.latest.retain(|_, key| self.all.contains_key(key));
    }

    pub fn get(&self, key: ProcessKey) -> Option<&Process> {
        self.all.get(&key)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Process> {
        self.all.values()
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Process> {
        self.all.values_mut()
    }

    /// The visible ones, each after its parent, with its depth.
    pub fn tree(&self, now_ms: u64) -> Vec<(ProcessKey, u16)> {
        let mut keys: Vec<_> = self
            .iter()
            .filter(|p| p.visible(now_ms))
            .map(|p| p.key)
            .collect();
        keys.sort_unstable_by_key(|key| (key.started_ms, key.pid));
        let mut by_pid: HashMap<u32, Vec<ProcessKey>> = HashMap::new();
        for key in &keys {
            by_pid.entry(key.pid).or_default().push(*key);
        }

        let mut roots = Vec::new();
        let mut children: HashMap<ProcessKey, Vec<ProcessKey>> = HashMap::new();
        for key in &keys {
            // A "parent" younger than the child is another process with the PID reused.
            let older =
                |parent: &&ProcessKey| parent.started_ms <= key.started_ms && *parent != key;
            let parents = by_pid.get(&self.all[key].info.parent_pid);
            match parents.and_then(|parents| parents.iter().rfind(older)) {
                Some(parent) => children.entry(*parent).or_default().push(*key),
                None => roots.push(*key),
            }
        }

        let mut tree = Vec::with_capacity(keys.len());
        let mut seen = HashSet::with_capacity(keys.len());
        // After the roots come all of them, in case two are each other's parent.
        for root in roots.into_iter().chain(keys) {
            let mut stack = vec![(root, 0_u16)];
            while let Some((key, depth)) = stack.pop() {
                if !seen.insert(key) {
                    continue;
                }
                tree.push((key, depth));
                let below = children.get(&key).into_iter().flatten().rev();
                stack.extend(below.map(|child| (*child, depth.saturating_add(1))));
            }
        }
        tree
    }
}
