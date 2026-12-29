//! The running firewall: joins the decisions with the system filters.

use std::{
    collections::BTreeSet,
    io,
    sync::{Arc, Mutex, mpsc},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use controller_protocol::{
    CustomRule, ErrorCode, Event, FirewallCommand, FirewallProblem, FirewallStatus, Query,
    Signature, WindowsRule,
};

use crate::{
    firewall::{AppTable, Attempt, Firewall, Presence, Rules},
    rule::{self, Known},
    runner::{Clock, lock},
    system::{Wall, WallTools},
    view,
};

/// How often programs that no longer exist are looked for.
pub const CLEAN_EVERY: Duration = Duration::from_secs(3_600);
/// For each cleanup, how many times to check whether simplewall is still there.
const TICKS: u32 = 60;
/// The longest a permission for a while can be, in minutes.
const MAX_PASS: u32 = 24 * 60;
/// Windows notices waiting. If it fills up they are lost: the program will try again.
const QUEUE: usize = 10_000;

enum News {
    Attempt(Attempt),
    /// Programs decided without looking at who signs them.
    Unsigned(Vec<String>),
    /// It was turned on or off.
    Switched(bool),
    Stop,
}

pub struct Guard {
    shared: Arc<Mutex<Shared>>,
    clock: Clock,
    news: mpsc::SyncSender<News>,
    thread: Option<JoinHandle<()>>,
}

/// `Firewall::over` or `Firewall::shut`.
type Held = fn(&mut Firewall) -> &mut BTreeSet<String>;

struct Shared {
    firewall: Firewall,
    wall: Box<dyn Wall>,
    simplewall: bool,
    problem: Option<FirewallProblem>,
    /// The filters or their reports are missing, or may be: it is tried again every minute.
    unready: bool,
    news: mpsc::SyncSender<News>,
}

impl Guard {
    pub fn start(wall: Box<dyn Wall>, clean_every: Duration) -> Self {
        let (news, inbox) = mpsc::sync_channel(QUEUE);
        let (rules, problem) = match wall.load() {
            Ok(rules) => (rules, None),
            Err(_) => (Rules::default(), Some(FirewallProblem::Damaged)),
        };
        let tools = wall.tools();
        let shared = Arc::new(Mutex::new(Shared {
            firewall: Firewall::new(rules),
            wall,
            simplewall: false,
            problem,
            unready: false,
            news: news.clone(),
        }));
        let clock = Clock::new();
        let own = shared.clone();
        let thread = thread::spawn(move || run(&own, &tools, clock, &inbox, clean_every / TICKS));
        Self {
            shared,
            clock,
            news,
            thread: Some(thread),
        }
    }

    pub fn status(&self) -> Event {
        lock(&self.shared).status()
    }

    pub fn query(&self, query: &Query) -> Event {
        let shared = lock(&self.shared);
        match shared.firewall.select(query) {
            Ok(rows) => Event::FirewallRows {
                total: rows.len() as u32,
                offset: query.offset,
                rows: view::page(&rows, query).to_vec(),
            },
            Err(event) => event,
        }
    }

    pub fn csv(&self, query: &Query, separator: char) -> Result<(String, u32), Event> {
        let shared = lock(&self.shared);
        let rows = shared.firewall.select(query)?;
        Ok((view::csv(&AppTable, &rows, separator), rows.len() as u32))
    }

    /// The programs whose quota has run out, by file name in lowercase. If they could not be
    /// blocked, it is tried again the next time.
    pub fn limit(&self, over: BTreeSet<String>) {
        lock(&self.shared).hold(|firewall| &mut firewall.over, over);
    }

    /// Whether it is being blocked for its quota.
    pub fn cuts(&self, name: &str) -> bool {
        let shared = lock(&self.shared);
        shared.working() && shared.firewall.over.contains(&name.to_lowercase())
    }

    /// Whether it asks about this program, or has asked.
    pub fn asked(&self, path: &str) -> bool {
        let shared = lock(&self.shared);
        shared.working() && shared.firewall.knows(path)
    }

    /// The user's own rules that are on.
    pub fn rules(&self) -> Vec<CustomRule> {
        let rules = &lock(&self.shared).firewall.rules.custom;
        rules.iter().filter(|rule| rule.on).cloned().collect()
    }

    /// What they name has been seen.
    pub fn learn(&self, new: Known) {
        lock(&self.shared).update(|firewall| firewall.known.learn(new));
    }

    pub fn command(&self, command: FirewallCommand) -> Event {
        lock(&self.shared).command(command, self.clock.now_ms())
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.news.send(News::Stop);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Shared {
    fn status(&self) -> Event {
        let rules = &self.firewall.rules;
        let windows = self.wall.windows_rules().iter();
        Event::Firewall(Box::new(FirewallStatus {
            on: rules.on,
            available: self.wall.available(),
            simplewall: self.simplewall,
            windows: windows
                .map(|&(id, on)| WindowsRule {
                    id: id.into(),
                    on: rules.windows.get(id).copied().unwrap_or(on),
                })
                .collect(),
            rules: rules.custom.clone(),
            idle: self.firewall.idle(),
            waiting: self.firewall.waiting(),
            notice: self.firewall.notice(),
            problem: self.problem,
        }))
    }

    fn command(&mut self, command: FirewallCommand, now_ms: u64) -> Event {
        let refuse = |code, message: String| Event::Error { code, message };
        if !self.wall.available() {
            return refuse(ErrorCode::Unavailable, "administrator is required".into());
        }
        let done = match command {
            FirewallCommand::Enable => self.switch(true),
            FirewallCommand::Disable => self.switch(false),
            FirewallCommand::Decide { path, decision } => {
                self.change(|firewall| firewall.decide(&path, decision))
            }
            FirewallCommand::Later { path } => {
                self.firewall.later(&path, now_ms);
                Ok(())
            }
            FirewallCommand::AllowFor { path, minutes } => {
                if !(1..=MAX_PASS).contains(&minutes) {
                    return refuse(ErrorCode::BadRequest, format!("{minutes} minutes"));
                }
                let until_ms = now_ms + u64::from(minutes) * 60_000;
                let done = self.change(|firewall| firewall.allow_for(&path, until_ms));
                // Once it ends it asks again, but only if it tries.
                done.map(|()| self.firewall.later(&path, now_ms))
            }
            FirewallCommand::Hours { name, hours } => {
                if !hours.is_none_or(|hours| hours.valid()) {
                    return refuse(ErrorCode::BadRequest, "those hours cannot be kept".into());
                }
                let done = self.change(|firewall| firewall.rules.set_hours(&name, hours));
                self.turn(now_ms);
                done
            }
            FirewallCommand::Forget { path } => self.change(|firewall| firewall.forget(&path)),
            FirewallCommand::Import { allow, block } => {
                let done = self.change(|firewall| firewall.import(&allow, &block));
                if done.is_ok() {
                    // If it is lost, their next version asks instead of inheriting.
                    let paths = [allow, block].concat();
                    let _ = self.news.try_send(News::Unsigned(paths));
                }
                done
            }
            FirewallCommand::Windows { id, on } => {
                if !self
                    .wall
                    .windows_rules()
                    .iter()
                    .any(|(known, _)| *known == id)
                {
                    return refuse(ErrorCode::BadRequest, format!("there is no rule {id}"));
                }
                self.change(|firewall| {
                    firewall.rules.windows.insert(id, on);
                })
            }
            FirewallCommand::Rules { rules } => {
                if let Some(wrong) = self.wrong(&rules) {
                    return refuse(ErrorCode::BadRequest, wrong);
                }
                self.change(|firewall| firewall.rules.custom = rules)
            }
        };
        match done {
            Ok(()) => self.status(),
            Err(error) => refuse(ErrorCode::Io, error.to_string()),
        }
    }

    /// If it is an account that Windows does not know, just its name.
    fn wrong(&self, rules: &[CustomRule]) -> Option<String> {
        // One deleted later must not keep the other rules from being changed.
        let kept = self.firewall.rules.custom.iter();
        let kept: Vec<_> = kept.flat_map(|rule| &rule.users).collect();
        rules.iter().find_map(|rule| {
            if let Err(wrong) = rule::check(rule) {
                return Some(format!("{}: {wrong:?}", rule.name));
            }
            let unknown = rule
                .users
                .iter()
                .find(|user| !kept.contains(user) && !self.wall.account(user))?;
            Some(unknown.clone())
        })
    }

    fn switch(&mut self, on: bool) -> io::Result<()> {
        self.change(|firewall| firewall.rules.on = on)?;
        (self.problem, self.unready) = (None, false);
        if on {
            self.watch();
        }
        if self.news.try_send(News::Switched(on)).is_err() {
            self.problem = Some(FirewallProblem::Autostart);
        }
        Ok(())
    }

    /// Either it ends up applied and saved, or everything stays as it was.
    fn change(&mut self, edit: impl FnOnce(&mut Firewall)) -> io::Result<()> {
        self.still_on();
        let before = self.firewall.rules.clone();
        edit(&mut self.firewall);
        if self.firewall.rules == before {
            return Ok(());
        }
        let done = self
            .put()
            .and_then(|()| self.wall.save(&self.firewall.rules));
        if done.is_err() {
            self.firewall.rules = before;
            let _ = self.put();
        }
        done
    }

    /// Changes which programs are blocked for now, for one reason or the other.
    fn hold(&mut self, which: Held, names: BTreeSet<String>) {
        if *which(&mut self.firewall) == names {
            return;
        }
        let before = std::mem::replace(which(&mut self.firewall), names);
        if self.still_on() && self.put().is_err() {
            *which(&mut self.firewall) = before;
            self.failed();
        }
    }

    /// Something the user's rules depend on: only if they change is anything put in place.
    fn update(&mut self, edit: impl FnOnce(&mut Firewall)) {
        let (known, moment) = (self.firewall.known.clone(), self.firewall.moment);
        let before = self.firewall.orders();
        edit(&mut self.firewall);
        if self.firewall.orders() != before && self.still_on() && self.put().is_err() {
            (self.firewall.known, self.firewall.moment) = (known, moment);
            self.failed();
        }
    }

    /// Ends the permissions that are over at that time.
    fn end_passes(&mut self, now_ms: u64) {
        let ended = |firewall: &mut Firewall| {
            firewall.rules.passes.retain(|pass| pass.until_ms > now_ms);
        };
        if self.wall.available() && self.change(ended).is_err() {
            self.failed();
        }
    }

    /// What depends on the time: ends the permissions that are over, and opens and closes.
    fn turn(&mut self, now_ms: u64) {
        self.end_passes(now_ms);
        let moment = self.wall.moment();
        let shut = self.firewall.rules.shut(moment);
        self.hold(|firewall| &mut firewall.shut, shut);
        self.update(|firewall| firewall.moment = moment);
    }

    fn put(&mut self) -> io::Result<()> {
        match self.firewall.rules.on {
            true => self.wall.apply(&self.firewall.in_force()),
            false => self.wall.remove(),
        }
    }

    fn watch(&mut self) {
        let news = self.news.clone();
        let sink = Arc::new(move |attempt| drop(news.try_send(News::Attempt(attempt))));
        if self.wall.watch(sink).is_err() {
            (self.problem, self.unready) = (Some(FirewallProblem::Watch), true);
        }
    }

    /// Puts what was decided in place and listens to what it blocks.
    fn resume(&mut self) {
        self.unready = false;
        if let Some(FirewallProblem::Filters | FirewallProblem::Watch) = self.problem {
            self.problem = None;
        }
        if self.put().is_err() {
            self.failed();
        }
        self.watch();
    }

    /// Keeps what was seen without a decision. Where each one tried to go last, only on closing.
    fn remember(&mut self, closing: bool) {
        let memory = self.firewall.memory();
        let old = &self.firewall.rules.memory;
        if !self.wall.available() || *old == memory || (!closing && old.same(&memory)) {
            return;
        }
        let old = std::mem::replace(&mut self.firewall.rules.memory, memory);
        if self.wall.save(&self.firewall.rules).is_err() {
            self.firewall.rules.memory = old; // it is tried again in a minute
        }
    }

    /// All together: each change puts every filter again.
    fn signed(&mut self, signatures: &[(String, Signature)]) {
        // Without it, their next version asks instead of inheriting.
        let _ = self.change(|firewall| firewall.rules.signed(signatures));
    }

    fn working(&self) -> bool {
        self.firewall.rules.on && self.wall.available()
    }

    /// The same, before touching the filters: `--turn-off-firewall` may have been used meanwhile,
    /// and it only says so in what is saved.
    fn still_on(&mut self) -> bool {
        if self.working() && self.wall.load().is_ok_and(|saved| !saved.on) {
            self.firewall.rules.on = false;
            (self.problem, self.unready) = (None, false);
            let _ = self.wall.remove(); // those put while it was being turned off
        }
        self.working()
    }

    /// It is said until they are put, within a minute.
    fn failed(&mut self) {
        (self.problem, self.unready) = (Some(FirewallProblem::Filters), true);
    }
}

fn run(
    shared: &Mutex<Shared>,
    tools: &WallTools,
    clock: Clock,
    inbox: &mpsc::Receiver<News>,
    tick: Duration,
) {
    lock(shared).simplewall = (tools.simplewall)();
    {
        let mut shared = lock(shared);
        // Without decisions it starts off: it must not keep blocking what they had set.
        if shared.problem == Some(FirewallProblem::Damaged) && shared.wall.available() {
            let _ = shared.wall.remove();
        }
    }
    if lock(shared).working() {
        tidy(shared, tools);
        {
            let mut shared = lock(shared);
            shared.turn(clock.now_ms());
            // They are still in place since last time, but this version may bring others.
            shared.resume();
        }
        // Now too: the copy that Windows opens may be from an earlier version.
        autostart(shared, tools, true);
    }
    let (mut unsigned, mut signed) = (Vec::new(), Vec::new());
    let mut next = Instant::now() + tick;
    for turn in 1_u32.. {
        // Even if attempts never stop arriving.
        while let left = next.saturating_duration_since(Instant::now())
            && !left.is_zero()
        {
            // One at a time and only if nothing else waits: there may be hundreds.
            let wait = match unsigned.is_empty() {
                true => left,
                false => Duration::ZERO,
            };
            match inbox.recv_timeout(wait) {
                Ok(News::Attempt(attempt)) => look_at(shared, tools, attempt, clock),
                Ok(News::Switched(on)) => {
                    lock(shared).turn(clock.now_ms());
                    autostart(shared, tools, on);
                    tidy(shared, tools);
                }
                Ok(News::Unsigned(paths)) => unsigned.extend(paths),
                Ok(News::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let mut shared = lock(shared);
                    shared.signed(&signed);
                    // The filters stay, and nobody would be here to end them.
                    shared.end_passes(u64::MAX);
                    return shared.remember(true);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let Some(path) = unsigned.pop() else { continue };
                    let signature = (tools.verifier)(&path);
                    signed.push((path, signature));
                    if unsigned.is_empty() {
                        lock(shared).signed(&std::mem::take(&mut signed));
                    }
                }
            }
        }
        next = Instant::now() + tick;
        let simplewall = (tools.simplewall)();
        {
            let mut shared = lock(shared);
            shared.simplewall = simplewall;
            // Before the turn: if that one fails, it has to be said.
            if shared.unready && shared.still_on() {
                shared.resume();
            }
            // shortcut: they open, close and end up to a minute late, until someone needs more.
            shared.turn(clock.now_ms());
            shared.remember(false);
        }
        if turn.is_multiple_of(TICKS) {
            tidy(shared, tools);
        }
    }
}

/// Copying the program takes time: without the lock.
fn autostart(shared: &Mutex<Shared>, tools: &WallTools, on: bool) {
    if (tools.autostart)(on).is_err() {
        lock(shared).problem = Some(FirewallProblem::Autostart);
    }
}

/// The signature takes time: it is checked without the lock.
fn look_at(shared: &Mutex<Shared>, tools: &WallTools, attempt: Attempt, clock: Clock) {
    let path = attempt.path.clone();
    {
        let mut shared = lock(shared);
        let rules = &shared.firewall.rules.custom;
        let paths = std::iter::once(&*path);
        let known = rule::known(rules, paths, std::iter::empty(), std::iter::empty());
        shared.update(|firewall| firewall.known.learn(known));
        // Its file was missing when the filters were put, as on a USB drive that was not there.
        if !shared.unready && shared.firewall.allows(&attempt) && shared.still_on() {
            // Windows reports late: whatever comes until the next minute waits for it.
            shared.unready = true;
            if shared.put().is_err() {
                shared.failed();
            }
        }
    }
    if !lock(shared).firewall.attempt(attempt, clock.now_ms()) {
        return;
    }
    let signature = (tools.verifier)(&path);
    let mut shared = lock(shared);
    let inherits = |firewall: &mut Firewall| {
        firewall.verified(&path, signature);
    };
    if shared.change(inherits).is_err() {
        shared.failed();
    }
}

/// Out go the programs that no longer exist. The disk may be slow: checked without the lock.
fn tidy(shared: &Mutex<Shared>, tools: &WallTools) {
    let paths = {
        let shared = lock(shared);
        if !shared.working() {
            return;
        }
        shared.firewall.paths()
    };
    let gone: Vec<_> = paths
        .into_iter()
        .filter(|path| (tools.presence)(path) == Presence::Gone)
        .collect();
    let mut shared = lock(shared);
    let presence = |path: &str| match gone.iter().any(|gone| gone == path) {
        true => Presence::Gone,
        false => Presence::Unknown,
    };
    let done = shared.change(|firewall| drop(firewall.clean(presence)));
    if done.is_err() {
        shared.failed();
    }
}
