//! What is told when something is not as usual.

use serde::{Deserialize, Serialize};

use crate::{Endpoint, Place, ProxySetting, Signature};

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
    Listening { port: u16 },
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
    AllSeen,
    Kind {
        kind: AlertKind,
        on: bool,
    },
    /// Not to tell about this program, or to tell again.
    Mute {
        name: String,
        on: bool,
    },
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
}
