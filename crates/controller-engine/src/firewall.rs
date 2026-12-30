//! Which programs can connect. It decides without knowing Windows or the clock.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::SocketAddr,
};

use controller_protocol::{
    AppStatus, Column, CustomRule, Decision, Event, FirewallRow, Hours, Notice, Proto, Query,
    Signature, SignatureStatus,
};
use serde::{Deserialize, Serialize};

use crate::{
    monitor::endpoint,
    rule::{self, Known, Order},
    view::{self, Cell},
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct App {
    pub path: String,
    pub decision: Decision,
    /// Who signed it when the decision was made: once it updates, this file will be gone.
    pub signer: Option<String>,
}

/// A permission for a while.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pass {
    pub path: String,
    pub until_ms: u64,
}

/// What is saved.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rules {
    pub on: bool,
    pub apps: Vec<App>,
    /// Windows rules changed by the user; the others, as they come by default.
    pub windows: BTreeMap<String, bool>,
    pub passes: Vec<Pass>,
    /// By file name in lowercase: they hold for every version.
    pub hours: BTreeMap<String, Hours>,
    /// The user's own rules. The first one that fits wins over what was decided.
    pub custom: Vec<CustomRule>,
    pub memory: Memory,
    /// What those mean now. Only in what is put in force.
    #[serde(skip)]
    pub orders: Vec<Order>,
}

/// What nobody decided, but would be missed on opening again.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Memory {
    pub waiting: Vec<Waiting>,
    pub known: Known,
}

impl Memory {
    /// Except for where each one tried to go last, and when.
    pub fn same(&self, other: &Memory) -> bool {
        let paths = |memory: &Memory| -> Vec<_> {
            let waiting = memory.waiting.iter();
            waiting.map(|one| one.last.path.clone()).collect()
        };
        self.known == other.known && paths(self) == paths(other)
    }
}

/// A program without an answer yet.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Waiting {
    pub last: Attempt,
    pub last_ms: u64,
}

/// A connection that was blocked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Attempt {
    pub path: String,
    pub remote: SocketAddr,
    pub proto: Option<Proto>,
    pub inbound: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Presence {
    Exists,
    Gone,
    /// The drive is missing or cannot be read.
    Unknown,
}

/// Nobody looks through more pending programs than this: the one idle the longest is forgotten.
const MAX_WAITING: usize = 1_000;
/// How long "Later" keeps quiet.
const LATER_MS: u64 = 15 * 60_000;

/// A program that tried to connect.
struct Seen {
    last: Attempt,
    /// `None`: still being checked.
    signature: Option<Signature>,
    /// From another time: its file may be another one by now.
    old: bool,
    attempts: u64,
    last_ms: u64,
    /// In order of arrival.
    order: u64,
    asks: bool,
    quiet_until_ms: u64,
}

#[derive(Default)]
pub struct Firewall {
    pub rules: Rules,
    /// Programs whose quota has run out, by file name in lowercase.
    pub over: BTreeSet<String>,
    /// Those that may not connect at this time. The same way.
    pub shut: BTreeSet<String>,
    /// What has been seen of what the user's rules name.
    pub known: Known,
    /// Weekday from Monday and minute of the day.
    pub moment: (usize, u16),
    /// By lowercase path.
    seen: HashMap<String, Seen>,
    arrived: u64,
}

fn key(path: &str) -> String {
    path.to_lowercase()
}

pub fn file_name(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

/// The path with each number replaced by `#`: the same in every version of a program.
pub(crate) fn shape(path: &str) -> String {
    let mut shape = String::new();
    for letter in key(path).chars() {
        match letter.is_ascii_digit() {
            true if shape.ends_with('#') => {}
            true => shape.push('#'),
            false => shape.push(letter),
        }
    }
    shape
}

fn valid_signer(signature: &Signature) -> Option<&str> {
    let valid = signature.status == SignatureStatus::Valid;
    signature.signer.as_deref().filter(|_| valid)
}

impl Rules {
    pub fn find(&self, path: &str) -> Option<&App> {
        let path = key(path);
        self.apps.iter().find(|app| key(&app.path) == path)
    }

    /// Without `signature`, the signer already known is kept.
    pub fn decide(&mut self, path: &str, decision: Decision, signature: Option<&Signature>) {
        let signer = match signature {
            Some(signature) => valid_signer(signature).map(String::from),
            None => self.find(path).and_then(|app| app.signer.clone()),
        };
        self.forget(path);
        self.apps.push(App {
            path: path.into(),
            decision,
            signer,
        });
    }

    pub fn forget(&mut self, path: &str) {
        let path = key(path);
        self.apps.retain(|app| key(&app.path) != path);
        self.passes.retain(|pass| key(&pass.path) != path);
    }

    fn pass(&self, path: &str) -> Option<&Pass> {
        let path = key(path);
        self.passes.iter().find(|pass| key(&pass.path) == path)
    }

    pub fn set_hours(&mut self, name: &str, hours: Option<Hours>) {
        match hours {
            Some(hours) => self.hours.insert(key(name), hours),
            None => self.hours.remove(&key(name)),
        };
    }

    /// The programs that may not connect at that time.
    pub fn shut(&self, (day, minute): (usize, u16)) -> BTreeSet<String> {
        let now = |(_, hours): &(&String, &Hours)| hours.covers(day, minute);
        let shut = self.hours.iter().filter(now);
        shut.map(|(name, _)| name.clone()).collect()
    }

    /// Who signs those that had it unknown.
    pub fn signed(&mut self, signatures: &[(String, Signature)]) {
        for (path, signature) in signatures {
            let path = key(path);
            let mut apps = self.apps.iter_mut();
            let app = apps.find(|app| key(&app.path) == path && app.signer.is_none());
            if let Some(app) = app {
                app.signer = valid_signer(signature).map(String::from);
            }
        }
    }

    /// The decision about another version of the same program, if there is no doubt.
    pub fn inherited(&self, path: &str, signature: &Signature) -> Option<Decision> {
        let signer = valid_signer(signature)?;
        let shape_of_new = shape(path);
        let same =
            |app: &&App| app.signer.as_deref() == Some(signer) && shape(&app.path) == shape_of_new;
        let mut decisions = self.apps.iter().filter(same).map(|app| app.decision);
        let first = decisions.next()?;
        decisions.all(|other| other == first).then_some(first)
    }
}

impl Firewall {
    pub fn new(rules: Rules) -> Self {
        let Memory { mut waiting, known } = rules.memory.clone();
        waiting.sort_by_key(|one| one.last_ms);
        let seen = waiting.into_iter().zip(1..).map(|(one, order)| {
            let seen = Seen {
                last: one.last,
                signature: None,
                old: true,
                attempts: 0,
                last_ms: one.last_ms,
                order,
                asks: false,
                quiet_until_ms: 0,
            };
            (key(&seen.last.path), seen)
        });
        let seen: HashMap<_, _> = seen.collect();
        Self {
            rules,
            known,
            arrived: seen.len() as u64,
            seen,
            ..Self::default()
        }
    }

    pub fn memory(&self) -> Memory {
        let waiting = self.pending().map(|(_, seen)| Waiting {
            last: seen.last.clone(),
            last_ms: seen.last_ms,
        });
        let mut waiting: Vec<_> = waiting.collect();
        waiting.sort_by(|one, other| one.last.path.cmp(&other.last.path));
        Memory {
            waiting,
            known: self.known.clone().named_by(&self.rules.custom),
        }
    }

    fn status(&self, app: &App) -> AppStatus {
        let name = key(file_name(&app.path));
        match app.decision {
            Decision::Block => AppStatus::Blocked,
            Decision::Allow if self.over.contains(&name) => AppStatus::OverQuota,
            Decision::Allow if self.shut.contains(&name) => AppStatus::OffHours,
            Decision::Allow => AppStatus::Allowed,
        }
    }

    /// What was decided, without those blocked for now and with those allowed for a while.
    pub fn in_force(&self) -> Rules {
        let mut rules = self.rules.clone();
        for app in &mut rules.apps {
            if self.status(app) != AppStatus::Allowed {
                app.decision = Decision::Block;
            }
        }
        for pass in std::mem::take(&mut rules.passes) {
            rules.decide(&pass.path, Decision::Allow, None);
        }
        rules.orders = self.orders();
        rules
    }

    /// Whether it should have gone through.
    pub fn allows(&self, attempt: &Attempt) -> bool {
        let Attempt {
            path,
            remote,
            proto,
            inbound,
        } = attempt;
        let rules = self.in_force();
        let mut orders = rules.orders.iter();
        let own = orders.find(|order| order.fits(path, *proto, *remote, *inbound));
        let own = own.map(|order| order.decision);
        own.or(rules.find(path).map(|app| app.decision)) == Some(Decision::Allow)
    }

    pub fn orders(&self) -> Vec<Order> {
        // Those already decided count as seen: by the time one connects, it would be late.
        let mut known = self.known.clone();
        let apps = self.rules.apps.iter().map(|app| app.path.clone());
        known.programs.extend(apps);
        rule::orders(&self.rules.custom, &known, self.moment)
    }

    /// Which of the user's rules are on but reach nobody now.
    pub fn idle(&self) -> Vec<u32> {
        let orders = self.orders();
        let rules = self.rules.custom.iter().zip(0..);
        let idle = rules.filter(|(rule, rank)| rule.on && !orders.iter().any(|o| o.rank == *rank));
        idle.map(|(_, rank)| rank).collect()
    }

    pub fn allow_for(&mut self, path: &str, until_ms: u64) {
        self.rules
            .passes
            .retain(|pass| key(&pass.path) != key(path));
        self.rules.passes.push(Pass {
            path: path.into(),
            until_ms,
        });
    }

    /// Whether there is a decision about it, or one is waited for.
    pub fn knows(&self, path: &str) -> bool {
        let path = key(path);
        let decided = |app: &App| key(&app.path) == path;
        self.seen.contains_key(&path) || self.rules.apps.iter().any(decided)
    }

    /// `true` the first time it is seen since opening: its signature must be checked and reported with `verified`.
    pub fn attempt(&mut self, attempt: Attempt, now_ms: u64) -> bool {
        let key = key(&attempt.path);
        if let Some(seen) = self.seen.get_mut(&key) {
            seen.last = Attempt {
                path: std::mem::take(&mut seen.last.path),
                ..attempt
            };
            seen.attempts += 1;
            seen.last_ms = now_ms;
            seen.asks |= now_ms >= seen.quiet_until_ms;
            return std::mem::take(&mut seen.old);
        }
        self.arrived += 1;
        let seen = Seen {
            last: attempt,
            signature: None,
            old: false,
            attempts: 1,
            last_ms: now_ms,
            order: self.arrived,
            asks: true,
            quiet_until_ms: 0,
        };
        self.seen.insert(key, seen);
        if self.pending().count() > MAX_WAITING {
            let oldest = self
                .pending()
                .min_by_key(|(_, seen)| (seen.last_ms, seen.order));
            if let Some(oldest) = oldest.map(|(key, _)| key.clone()) {
                self.seen.remove(&oldest);
            }
        }
        true
    }

    /// Its signer is now known. `true` if it inherits the decision: the filters must be rebuilt.
    pub fn verified(&mut self, path: &str, signature: Signature) -> bool {
        let inherited = match self.rules.find(path) {
            Some(_) => None,
            None => self.rules.inherited(path, &signature),
        };
        if let Some(decision) = inherited {
            self.rules.decide(path, decision, Some(&signature));
        }
        if let Some(seen) = self.seen.get_mut(&key(path)) {
            seen.signature = Some(signature);
        }
        inherited.is_some()
    }

    fn pending(&self) -> impl Iterator<Item = (&String, &Seen)> {
        let apps = self.rules.apps.iter().map(|app| &app.path);
        let passes = self.rules.passes.iter().map(|pass| &pass.path);
        let decided: HashSet<_> = apps.chain(passes).map(|path| key(path)).collect();
        let orders = self.orders();
        let pending = move |(key, seen): &(&String, &Seen)| {
            // By the time its site or its file is known, a rule may have settled it.
            let Attempt {
                path,
                remote,
                proto,
                inbound,
            } = &seen.last;
            let settled = |order: &Order| order.fits(path, *proto, *remote, *inbound);
            !decided.contains(*key) && !orders.iter().any(settled)
        };
        self.seen.iter().filter(pending)
    }

    /// The notice to show next.
    pub fn notice(&self) -> Option<Notice> {
        let mut asking: Vec<_> = self.pending().map(|(_, seen)| seen).collect();
        asking.retain(|seen| seen.asks && seen.signature.is_some());
        let first = asking.iter().min_by_key(|seen| seen.order)?;
        Some(Notice {
            path: first.last.path.clone(),
            name: file_name(&first.last.path).into(),
            signature: first.signature.clone()?,
            remote: endpoint(first.last.remote),
            place: None, // the engine knows, and the next one
            moved: false,
            proto: first.last.proto,
            inbound: first.last.inbound,
            more: asking.len() as u32 - 1,
        })
    }

    /// How many programs have no decision, whether they notify or not.
    pub fn waiting(&self) -> u32 {
        self.pending().count() as u32
    }

    pub fn attempts(&self, path: &str) -> u64 {
        self.seen.get(&key(path)).map_or(0, |seen| seen.attempts)
    }

    /// It does not notify again until it tries once a while has passed.
    pub fn later(&mut self, path: &str, now_ms: u64) {
        if let Some(seen) = self.seen.get_mut(&key(path)) {
            seen.asks = false;
            seen.quiet_until_ms = now_ms + LATER_MS;
        }
    }

    pub fn decide(&mut self, path: &str, decision: Decision) {
        let seen = self.seen.get(&key(path));
        let signature = seen.and_then(|seen| seen.signature.as_ref());
        self.rules.decide(path, decision, signature);
    }

    /// What another firewall had decided. What was decided here goes first.
    pub fn import(&mut self, allow: &[String], block: &[String]) {
        let apps = self.rules.apps.iter().map(|app| &app.path);
        let passes = self.rules.passes.iter().map(|pass| &pass.path);
        let mut decided: HashSet<_> = apps.chain(passes).map(|path| key(path)).collect();
        for (paths, decision) in [(allow, Decision::Allow), (block, Decision::Block)] {
            for path in paths {
                if decided.insert(key(path)) {
                    self.decide(path, decision);
                }
            }
        }
    }

    /// The decision goes first; without one, the program.
    pub fn forget(&mut self, path: &str) {
        if self.rules.find(path).is_none() && self.rules.pass(path).is_none() {
            self.seen.remove(&key(path));
        }
        self.rules.forget(path);
    }

    /// Every program something is saved about.
    pub fn paths(&self) -> Vec<String> {
        let decided = self.rules.apps.iter().map(|app| app.path.clone());
        let passes = self.rules.passes.iter().map(|pass| pass.path.clone());
        let pending = self.pending().map(|(_, seen)| seen.last.path.clone());
        let named = self.known.programs.iter().cloned();
        decided.chain(passes).chain(pending).chain(named).collect()
    }

    /// Forgets the programs that no longer exist. Returns which ones.
    pub fn clean(&mut self, presence: impl Fn(&str) -> Presence) -> Vec<String> {
        let mut gone = self.paths();
        gone.retain(|path| presence(path) == Presence::Gone);
        for path in &gone {
            self.rules.forget(path);
            self.seen.remove(&key(path));
            self.known.programs.remove(path);
        }
        gone
    }
}

impl Firewall {
    /// With no order requested, pending ones first, and the latest of those first.
    pub(crate) fn select(&self, query: &Query) -> Result<Vec<FirewallRow>, Event> {
        let decided = self.rules.apps.iter().map(|app| {
            let seen = self.seen.get(&key(&app.path));
            row(&app.path, self.status(app), app.signer.as_ref(), seen)
        });
        let undecided = |pass: &&Pass| self.rules.find(&pass.path).is_none();
        let passes = self.rules.passes.iter().filter(undecided).map(|pass| {
            let seen = self.seen.get(&key(&pass.path));
            row(&pass.path, AppStatus::Temporary, None, seen)
        });
        let pending = self
            .pending()
            .map(|(_, seen)| row(&seen.last.path, AppStatus::Pending, None, Some(seen)));
        let mut rows: Vec<_> = pending.chain(passes).chain(decided).collect();
        let orders = self.orders();
        let programs = orders.iter().filter_map(|order| order.programs.as_ref());
        let named: HashSet<_> = programs.flatten().map(|path| key(path)).collect();
        for row in &mut rows {
            row.ruled = named.contains(&key(&row.path));
            row.hours = self.rules.hours.get(&key(&row.name)).copied();
            if let Some(pass) = self.rules.pass(&row.path) {
                (row.status, row.until_ms) = (AppStatus::Temporary, Some(pass.until_ms));
            }
        }
        rows.sort_by_cached_key(|row| {
            let waits = row.status == AppStatus::Pending;
            (
                !waits,
                Reverse(row.last_ms.filter(|_| waits)),
                key(&row.name),
                key(&row.path),
            )
        });
        view::select(&AppTable, rows, query)
    }
}

fn row(path: &str, status: AppStatus, signer: Option<&String>, seen: Option<&Seen>) -> FirewallRow {
    // The current signature if it has been checked; otherwise, the one it had at decision time.
    let (known, signer) = match (seen, signer) {
        (Some(seen), _) if !seen.old => (SignatureStatus::Pending, None),
        (_, Some(signer)) => (SignatureStatus::Valid, Some(signer.clone())),
        (_, None) => (SignatureStatus::Unknown, None),
    };
    let signature = seen.and_then(|seen| seen.signature.clone());
    FirewallRow {
        path: path.into(),
        name: file_name(path).into(),
        status,
        until_ms: None,
        ruled: false,
        hours: None,
        remote: seen.map(|seen| endpoint(seen.last.remote)),
        last_ms: seen.map(|seen| seen.last_ms),
        attempts: seen.map_or(0, |seen| seen.attempts),
        signature: signature.unwrap_or(Signature {
            status: known,
            signer,
        }),
    }
}

pub(crate) struct AppTable;

impl view::Table for AppTable {
    type Item = FirewallRow;
    const COLUMNS: &'static [Column] = &[
        Column::Name,
        Column::Status,
        Column::Remote,
        Column::Attempts,
        Column::LastSeen,
        Column::Signature,
        Column::Path,
        Column::Hours,
    ];

    fn cell(&self, row: &FirewallRow, column: Column) -> Option<Cell> {
        match column {
            Column::Name => Some(Cell::text(&row.name)),
            Column::Status => Some(Cell::label(row.status)),
            Column::Hours => {
                let clock = |minute| format!("{:02}:{:02}", minute / 60, minute % 60);
                let hours = row.hours?;
                let text = format!("{}-{}", clock(hours.from), clock(hours.to));
                Some(Cell::text(&text))
            }
            Column::Remote => {
                let remote = row.remote.as_ref()?;
                let ip = remote.ip.parse().ok()?;
                Some(Cell::Address(SocketAddr::new(ip, remote.port)))
            }
            Column::Attempts => Some(Cell::Number(row.attempts)),
            Column::LastSeen => row.last_ms.map(Cell::Number),
            Column::Signature => Some(Cell::label(row.signature.status)),
            Column::Path => Some(Cell::text(&row.path)),
            _ => None,
        }
    }

    fn haystack(&self, row: &FirewallRow) -> String {
        let signer = row.signature.signer.as_deref().unwrap_or_default();
        let remote = row.remote.as_ref().map_or("", |remote| &remote.ip);
        format!("{}\n{signer}\n{remote}", row.path)
    }

    /// They already come by name, and sorting does not move equal ones.
    fn tie(&self, _: &FirewallRow) -> u64 {
        0
    }
}
