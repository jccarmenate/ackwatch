//! What is told when something is not as usual.

use serde::{Deserialize, Serialize};

use crate::{Endpoint, Place, ProxySetting, Query, Signature};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub id: u64,
    pub at_ms: u64,
    pub seen: bool,
    /// The program. `None`: it is about none.
    pub name: Option<String>,
    pub path: Option<String>,
    /// `None`: it does not matter here.
    pub signature: Option<Signature>,
    pub what: What,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum What {
    /// To the Internet, for the first time.
    Connected {
        /// `None`: where is not kept.
        remote: Option<Endpoint>,
        host: Option<String>,
        place: Option<Place>,
        /// Its name was known, from another folder.
        #[serde(default)]
        moved: bool,
    },
    /// To a network with a bad name.
    Listed {
        /// `None`: where is not kept.
        remote: Option<Endpoint>,
        host: Option<String>,
        place: Option<Place>,
    },
    /// On a port that can be reached from the network.
    Listening {
        /// The last one.
        port: u16,
        /// The others of the same program, the latest first. Those of remote control go apart.
        #[serde(default)]
        more: Vec<u16>,
    },
    /// Today, against its daily average, in bytes.
    Spike { used: u64, usual: u64 },
    /// Those there are now. Empty: none.
    Proxy { now: Vec<ProxySetting> },
    /// Servers set by hand that this adapter had never had.
    Dns { adapter: String, now: Vec<String> },
    /// Names that the `hosts` file did not have, or that it now sends to the Internet.
    Hosts {
        /// The first ones.
        names: Vec<Pointed>,
        total: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pointed {
    pub name: String,
    pub address: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    Connected,
    Listed,
    Listening,
    Spike,
    Proxy,
    Dns,
    Hosts,
}

/// How much it matters. Their names are sorted like this: first what matters most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// The only one with a card.
    Critical,
    Review,
    /// It is only in the list.
    Usual,
}

impl What {
    pub fn kind(&self) -> AlertKind {
        match self {
            What::Connected { .. } => AlertKind::Connected,
            What::Listed { .. } => AlertKind::Listed,
            What::Listening { .. } => AlertKind::Listening,
            What::Spike { .. } => AlertKind::Spike,
            What::Proxy { .. } => AlertKind::Proxy,
            What::Dns { .. } => AlertKind::Dns,
            What::Hosts { .. } => AlertKind::Hosts,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case")]
pub enum AlertCommand {
    /// Its card has been shown. It is still unseen in the list.
    Told {
        id: u64,
    },
    Seen {
        id: u64,
    },
    /// Whoever was looking at the list has left it. The critical ones are only seen by opening them,
    /// and what was removed no longer comes back.
    Left,
    Kind {
        kind: AlertKind,
        on: bool,
    },
    /// Not to tell about these programs, whose alerts go, or to tell again.
    Mute {
        names: Vec<String>,
        on: bool,
    },
    Remove {
        ids: Vec<u64>,
    },
    /// Removes those that this finds. The critical ones, only if it asks for them alone.
    Clear {
        query: Box<Query>,
    },
    /// Brings back the last ones removed.
    Undo,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AlertStatus {
    /// It is watching. Otherwise, for want of permissions, the rest is not known.
    pub watching: bool,
    /// Until then it only learns what is usual.
    pub learning_until_ms: Option<u64>,
    /// Of those that are not usual.
    pub unseen: u32,
    /// How many of them are critical.
    pub critical: u32,
    /// What has just happened, for the card.
    pub notice: Option<Alert>,
    /// The kinds that are off.
    pub off: Vec<AlertKind>,
    pub muted: Vec<String>,
    /// How many `Undo` would bring back.
    pub removed: u32,
}
