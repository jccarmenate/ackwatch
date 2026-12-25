//! The domain name behind each address.

use std::{collections::HashMap, net::IpAddr};

use controller_protocol::{Host, ProcessKey};

/// shortcut: past this many the oldest are not told apart and all are forgotten, evict one by
/// one if a machine ever gets here in normal use.
const MAX_ASKED: usize = 16_384;
/// The notice of the question may arrive after that of the connection it was for.
const LATE_MS: u64 = 2_000;

#[derive(Default)]
pub struct Names {
    /// What each process asked, and when.
    asked: HashMap<(ProcessKey, IpAddr), (String, u64)>,
    /// What the whole machine remembers.
    remembered: HashMap<IpAddr, String>,
}

impl Names {
    pub fn asked(&mut self, by: ProcessKey, name: &str, addresses: &[IpAddr], now_ms: u64) {
        if self.asked.len() >= MAX_ASKED {
            self.asked.clear();
        }
        for address in addresses {
            let key = (by, address.to_canonical());
            self.asked.insert(key, (name.into(), now_ms));
        }
    }

    pub fn remember(&mut self, names: HashMap<IpAddr, String>) {
        self.remembered = names;
    }

    /// Every name with each of its addresses.
    pub fn all(&self) -> impl Iterator<Item = (&str, IpAddr)> {
        let asked = self.asked.iter();
        let asked = asked.map(|((_, address), (name, _))| (&**name, *address));
        let remembered = self.remembered.iter();
        asked.chain(remembered.map(|(address, name)| (&**name, *address)))
    }

    /// A question asked long after connecting was for something else.
    pub fn of(&self, owner: Option<ProcessKey>, address: IpAddr, since_ms: u64) -> Option<Host> {
        let asked = owner.and_then(|owner| self.asked.get(&(owner, address)));
        if let Some((name, _)) = asked.filter(|(_, at)| *at <= since_ms + LATE_MS) {
            return Some(Host {
                name: name.clone(),
                guess: false,
            });
        }
        let name = self.remembered.get(&address)?.clone();
        Some(Host { name, guess: true })
    }
}
