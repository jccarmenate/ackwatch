//! How much each application has used the network, day by day, and how much it may. No
//! destinations.

use std::collections::{BTreeMap, BTreeSet};

use controller_protocol::{Period, Quota, QuotaNotice, UsageRow, plus};
use serde::{Deserialize, Serialize};

use crate::journal::{SURE, expired};

/// How many are kept, with today.
const DAYS: u32 = 30;
/// What it takes to use much more than usual: this much in a day, so many times the daily average,
/// and as many other days to know it.
const SPIKE: u64 = 500 << 20;
const SPIKE_TIMES: u64 = 3;
const SPIKE_DAYS: usize = 3;

// shortcut: applications are told apart by name, so that a new version in another folder is still
// the same one. Two different ones with the same file name add up, until the path is needed too.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    /// Received and sent, by day and by application. A day without an entry was not measured.
    days: BTreeMap<u32, BTreeMap<String, (u64, u64)>>,
    /// Where each one was last seen.
    paths: BTreeMap<String, String>,
    /// And the day its notice was read.
    #[serde(default)]
    quotas: BTreeMap<String, (Quota, Option<u32>)>,
    /// Those not to be counted.
    #[serde(default)]
    pub ignored: BTreeSet<String>,
    /// Where each one connects is not kept either.
    #[serde(default)]
    pub no_history: bool,
}

/// How many days it covers, with today.
fn days(period: Period) -> u32 {
    match period {
        Period::Day => 1,
        Period::Month => DAYS,
    }
}

impl Usage {
    /// This day is being measured. What is too old goes.
    pub fn open(&mut self, day: u32) {
        if self.days.contains_key(&day) {
            return;
        }
        self.days.insert(day, BTreeMap::new());
        for old in expired(self.days.keys().copied(), DAYS, day) {
            self.days.remove(&old);
        }
        let (days, ignored) = (&self.days, &self.ignored);
        self.paths.retain(|name, _| {
            ignored.contains(name) || days.values().any(|apps| apps.contains_key(name))
        });
    }

    pub fn add(&mut self, day: u32, name: &str, path: Option<&str>, more: (u64, u64)) {
        let used = self.days.entry(day).or_default();
        let used = used.entry(name.into()).or_default();
        *used = plus(*used, more);
        if let Some(path) = path {
            self.paths.insert(name.into(), path.into());
        }
    }

    /// What had been saved, before what has been measured since.
    pub fn merge(&mut self, saved: Self) {
        for (day, apps) in saved.days {
            self.days.entry(day).or_default();
            for (name, used) in apps {
                self.add(day, &name, None, used);
            }
        }
        for (name, path) in saved.paths {
            self.paths.entry(name).or_insert(path);
        }
        for (name, quota) in saved.quotas {
            self.quotas.entry(name).or_insert(quota);
        }
        self.ignored.extend(saved.ignored);
        self.no_history |= saved.no_history;
    }

    pub fn set_quota(&mut self, name: &str, quota: Option<Quota>) {
        match quota {
            Some(quota) => drop(self.quotas.insert(name.into(), (quota, None))),
            None => drop(self.quotas.remove(name)),
        }
    }

    pub fn path(&self, name: &str) -> Option<String> {
        self.paths.get(name).cloned()
    }

    /// It has been used enough lately for the date to be believed.
    pub fn sure(&self, today: u32) -> bool {
        let recent = self.days.range(today.saturating_sub(DAYS - 1)..=today);
        recent.count() >= SURE
    }

    /// The file of each application, without its services.
    pub fn programs(&self) -> impl Iterator<Item = String> {
        let names = self.days.values().flat_map(BTreeMap::keys);
        names.map(|name| {
            let file = name.rsplit_once(" (").map(|(_, file)| file);
            let file = file.and_then(|file| file.strip_suffix(')'));
            file.unwrap_or(name).into()
        })
    }

    /// Those that have used today much more than usual, with both amounts.
    pub fn spikes(&self, today: u32) -> Vec<(String, u64, u64)> {
        let sum = |apps: &BTreeMap<String, (u64, u64)>, name: &String| {
            apps.get(name).map(|(down, up)| down.saturating_add(*up))
        };
        let Some(now) = self.days.get(&today) else {
            return Vec::new();
        };
        let much = now.keys().filter_map(|name| {
            let used = sum(now, name).filter(|used| *used >= SPIKE)?;
            let before = self.days.range(today.saturating_sub(DAYS - 1)..today);
            let before: Vec<_> = before.filter_map(|(_, apps)| sum(apps, name)).collect();
            let usual =
                before.iter().copied().fold(0, u64::saturating_add) / before.len().max(1) as u64;
            let more = before.len() >= SPIKE_DAYS && used >= usual.saturating_mul(SPIKE_TIMES);
            more.then(|| (name.clone(), used, usual))
        });
        much.collect()
    }

    pub fn has_quotas(&self) -> bool {
        !self.quotas.is_empty()
    }

    /// Its notice has been read. It comes back once what was used then no longer counts.
    pub fn seen(&mut self, name: &str, today: u32) {
        if let Some((_, seen)) = self.quotas.get_mut(name) {
            *seen = Some(today);
        }
    }

    /// The quotas that have run out, with what has been used.
    fn reached(&self, today: u32) -> impl Iterator<Item = (&String, u64, Quota, Option<u32>)> {
        let counted = |(name, _): &(&String, _)| !self.ignored.contains(*name);
        self.quotas
            .iter()
            .filter(counted)
            .filter_map(move |(name, &(quota, seen))| {
                let first = today.saturating_sub(days(quota.period) - 1);
                let used = self.days.range(first..=today);
                let used = used.filter_map(|(_, apps)| apps.get(name));
                let used = used.flat_map(|(down, up)| [*down, *up]);
                let used = used.fold(0, u64::saturating_add);
                (used >= quota.bytes).then_some((name, used, quota, seen))
            })
    }

    /// Those to be blocked, in lowercase.
    pub fn over(&self, today: u32) -> BTreeSet<String> {
        let blocked = self.reached(today).filter(|(_, _, quota, _)| quota.block);
        blocked.map(|(name, ..)| name.to_lowercase()).collect()
    }

    /// The next one to tell. It is not known here whether it could be blocked.
    pub fn notice(&self, today: u32) -> Option<QuotaNotice> {
        let unread = |&(_, _, quota, seen): &(&String, u64, Quota, Option<u32>)| {
            seen.is_none_or(|day| today.saturating_sub(day) >= days(quota.period))
        };
        let (name, used, quota, _) = self.reached(today).find(unread)?;
        Some(QuotaNotice {
            name: name.clone(),
            used,
            quota,
            blocked: false,
        })
    }

    /// By name.
    pub fn rows(&self, today: u32) -> Vec<UsageRow> {
        let measured = self.days.get(&today);
        // Those with a quota and the ignored too: otherwise it could not be undone.
        let set = self.quotas.keys().chain(&self.ignored);
        let mut all: BTreeMap<&String, (u64, u64)> = set.map(|name| (name, (0, 0))).collect();
        for (_, apps) in self.days.range(today.saturating_sub(DAYS - 1)..=today) {
            for (name, used) in apps {
                let sum = all.entry(name).or_default();
                *sum = plus(*sum, *used);
            }
        }
        let row = |(name, (down_bytes, up_bytes)): (&String, (u64, u64))| UsageRow {
            name: name.clone(),
            path: self.paths.get(name).cloned(),
            today: measured.map(|apps| {
                apps.get(name)
                    .map_or(0, |(down, up)| down.saturating_add(*up))
            }),
            total: down_bytes.saturating_add(up_bytes),
            down_bytes,
            up_bytes,
            quota: self.quotas.get(name).map(|(quota, _)| *quota),
            ignored: self.ignored.contains(name),
        };
        all.into_iter().map(row).collect()
    }
}
