//! How much each application has used the network, day by day. No destinations.

use std::collections::BTreeMap;

use controller_protocol::UsageRow;
use serde::{Deserialize, Serialize};

/// How many are kept, with today.
const DAYS: u32 = 30;

// shortcut: applications are told apart by name, so that a new version in another folder is still
// the same one. Two different ones with the same file name add up, until the path is needed too.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    /// Received and sent, by day and by application. A day without an entry was not measured.
    days: BTreeMap<u32, BTreeMap<String, (u64, u64)>>,
    /// Where each one was last seen.
    paths: BTreeMap<String, String>,
}

impl Usage {
    /// This day is being measured. What is too old goes.
    pub fn open(&mut self, day: u32) {
        if self.days.contains_key(&day) {
            return;
        }
        self.days.insert(day, BTreeMap::new());
        self.days.retain(|&old, _| old + DAYS > day);
        let days = &self.days;
        self.paths
            .retain(|name, _| days.values().any(|apps| apps.contains_key(name)));
    }

    pub fn add(&mut self, day: u32, name: &str, path: Option<&str>, (down, up): (u64, u64)) {
        let used = self.days.entry(day).or_default();
        let used = used.entry(name.into()).or_default();
        used.0 += down;
        used.1 += up;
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
    }

    /// By name.
    pub fn rows(&self, today: u32) -> Vec<UsageRow> {
        let measured = self.days.get(&today);
        let mut all: BTreeMap<&String, (u64, u64)> = BTreeMap::new();
        for (_, apps) in self.days.range(today.saturating_sub(DAYS - 1)..=today) {
            for (name, (down, up)) in apps {
                let sum = all.entry(name).or_default();
                sum.0 += down;
                sum.1 += up;
            }
        }
        let row = |(name, (down_bytes, up_bytes)): (&String, _)| UsageRow {
            name: name.clone(),
            path: self.paths.get(name).cloned(),
            today: measured.map(|apps| apps.get(name).map_or(0, |(down, up)| down + up)),
            total: down_bytes + up_bytes,
            down_bytes,
            up_bytes,
        };
        all.into_iter().map(row).collect()
    }
}
