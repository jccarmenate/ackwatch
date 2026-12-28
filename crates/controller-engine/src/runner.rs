//! The thread that asks the system and feeds the `Monitor`.

use std::{
    io::{self, ErrorKind},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use controller_protocol::{
    BasicReason, By, Check, ErrorCode, Event, Level, Nearby, Past, PortUse, Proto, ProxyAnswer,
    ProxyLookup, ProxyScan, Query, Trace,
};

use crate::{
    alerts::Alerts,
    check,
    journal::{Archive, Found, HistoryTable, KEPT, Shelf, Want, expired},
    monitor::Monitor,
    places::Places,
    route,
    system::{Coverage, EventSink, Probe, SystemSource, Verifier},
    usage::Usage,
    view,
};

const BEAT: Duration = Duration::from_millis(500);
// How many beats between questions, for each thing.
const COUNTERS_EVERY: u64 = 2;
const STATS_EVERY: u64 = 4;
const SLOW_EVERY: u64 = 10;
/// Half a minute: the firewall of Windows has hundreds of rules.
const RULES_EVERY: u64 = 60;
/// A minute: it is the most that is lost if the machine goes out.
const SAVE_EVERY: u64 = 120;
/// The history of a whole day is written each time: five minutes.
const HISTORY_EVERY: u64 = 600;
/// What is found in the history holds for this long.
const FOUND_MS: u64 = 2_000;
/// Reading a few days takes less than this: that way it does not flicker.
const READ_WAIT: Duration = Duration::from_millis(80);
/// With ETW, the process list only serves to correct missed notices.
const PROCESSES_EVERY: (u64, u64) = (20, 4);
const STATS_PER_TURN: usize = 500;
/// How many programs are asked at once whether they are a proxy.
const PROBES: usize = 16;
const TRACE_BEAT: Duration = Duration::from_secs(1);

/// A time that does not jump even if the machine's clock is changed.
#[derive(Clone, Copy)]
pub(crate) struct Clock {
    start: Instant,
    epoch_ms: u64,
}

impl Clock {
    pub(crate) fn new() -> Self {
        let epoch = SystemTime::now().duration_since(UNIX_EPOCH);
        Self {
            start: Instant::now(),
            epoch_ms: epoch.unwrap_or_default().as_millis() as u64,
        }
    }

    pub(crate) fn now_ms(self) -> u64 {
        self.epoch_ms + self.start.elapsed().as_millis() as u64
    }
}

/// What was last asked of the history.
#[derive(Default)]
struct Asked {
    want: Option<Want>,
    /// `None`: it is being read.
    shelf: Option<Arc<Shelf>>,
    found: Option<(Query, u64, Arc<Found>)>,
}

pub struct Runner {
    pub(crate) monitor: Arc<Mutex<Monitor>>,
    clock: Clock,
    pub(crate) probe: Arc<dyn Probe>,
    scanning: Arc<AtomicBool>,
    /// Which of the routes is being measured. Stopping it moves on to the next.
    tracing: Arc<AtomicU64>,
    archive: Arc<dyn Archive>,
    /// Held while the history is written or deleted.
    writing: Arc<Mutex<()>>,
    asked: Arc<Mutex<Asked>>,
    pub(crate) places: Arc<Places>,
    stop: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Runner {
    pub fn start(source: Box<dyn SystemSource>) -> Self {
        let monitor = Arc::new(Mutex::new(Monitor::new(Coverage {
            level: Level::Basic,
            reason: None,
        })));
        let clock = Clock::new();
        let probe = source.probe();
        let archive = source.archive();
        let places = Arc::new(Places::new(source.maps()));
        lock(&monitor).set_places(places.clone());
        let writing = Arc::default();
        let (stop, stopped) = mpsc::channel();
        let (shared, busy) = (monitor.clone(), Arc::clone(&writing));
        let thread = thread::spawn(move || run(source, &shared, &busy, clock, &stopped));
        Self {
            monitor,
            clock,
            probe,
            scanning: Arc::default(),
            tracing: Arc::default(),
            archive,
            writing,
            asked: Arc::default(),
            places,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    pub fn ask<T>(&self, question: impl FnOnce(&Monitor, u64) -> T) -> T {
        question(&lock(&self.monitor), self.clock.now_ms())
    }

    pub fn change<T>(&self, edit: impl FnOnce(&mut Monitor) -> T) -> T {
        edit(&mut lock(&self.monitor))
    }

    pub fn history(&self, query: &Query) -> Event {
        let (found, loading) = match self.find(query) {
            Ok(found) => found,
            Err(error) => return error,
        };
        Event::HistoryRows {
            total: found.rows.len() as u32,
            offset: query.offset,
            rows: view::page(&found.rows, query).to_vec(),
            bars: found.bars.clone(),
            first_day: found.first_day,
            loading,
            keeping: lock(&self.monitor).keeps_history(),
        }
    }

    pub fn history_csv(&self, query: &Query, separator: char) -> Result<(String, u32), Event> {
        let (found, loading) = self.find(query)?;
        if loading {
            return Err(Event::Error {
                code: ErrorCode::Unavailable,
                message: "it is still being read".into(),
            });
        }
        let csv = view::csv(&HistoryTable(query.spanish), &found.rows, separator);
        Ok((csv, found.rows.len() as u32))
    }

    pub fn clear_history(&self) -> io::Result<()> {
        let _writing = lock(&self.writing);
        self.archive.clear()?;
        let alerts = {
            let mut monitor = lock(&self.monitor);
            monitor.journal().clear();
            monitor.forget_places();
            monitor.alerts().cloned()
        };
        alerts.map_or(Ok(()), |alerts| self.archive.save_alerts(&alerts))
    }

    /// What there is so far, and whether it is still being read.
    fn find(&self, query: &Query) -> Result<(Arc<Found>, bool), Event> {
        let past = query.past.unwrap_or(Past {
            days: 1,
            back: 0,
            by: By::Connection,
        });
        let want = lock(&self.monitor).history_wanted(past);
        if lock(&self.asked).want.as_ref() != Some(&want) {
            self.read(&want);
        }
        // The page is not part of the question.
        let question = Query {
            offset: 0,
            limit: 0,
            ..query.clone()
        };
        let now = self.clock.now_ms();
        let mut asked = lock(&self.asked);
        if let Some((last, at, found)) = &asked.found
            && *last == question
            && now - at < FOUND_MS
        {
            return Ok((found.clone(), false));
        }
        let shelf = asked.shelf.clone();
        let loading = shelf.is_none();
        let shelf = shelf.unwrap_or_default();
        let found = lock(&self.monitor).find_history(&shelf, &want, past.by, query)?;
        let found = Arc::new(found);
        asked.found = (!loading).then(|| (question, now, found.clone()));
        Ok((found, loading))
    }

    /// On its own thread: a year takes a while.
    fn read(&self, want: &Want) {
        *lock(&self.asked) = Asked {
            want: Some(want.clone()),
            ..Asked::default()
        };
        let (archive, want) = (self.archive.clone(), want.clone());
        let asked = Arc::downgrade(&self.asked);
        let (done, wait) = mpsc::channel();
        thread::spawn(move || {
            let shelf = Shelf::read(&*archive, &want);
            if let Some(asked) = asked.upgrade() {
                let mut asked = lock(&asked);
                // Something else may have been asked meanwhile.
                if asked.want.as_ref() == Some(&want) {
                    asked.shelf = Some(Arc::new(shelf));
                }
            }
            let _ = done.send(());
        });
        let _ = wait.recv_timeout(READ_WAIT);
    }

    /// On its own thread: Windows may have to download the instructions.
    pub fn look_up(&self, url: String) {
        // As it is written in a browser.
        let url = match url.contains("://") {
            true => url,
            false => format!("https://{url}"),
        };
        let asking = ProxyLookup { url, answer: None };
        lock(&self.monitor).set_lookup(asking.clone());
        let (probe, monitor) = (self.probe.clone(), Arc::downgrade(&self.monitor));
        thread::spawn(move || {
            let answer = match probe.proxies_for(&asking.url) {
                Ok(proxies) if proxies.is_empty() => ProxyAnswer::Direct,
                Ok(proxies) => ProxyAnswer::Through(proxies),
                Err(_) => ProxyAnswer::Failed,
            };
            if let Some(monitor) = monitor.upgrade() {
                lock(&monitor).set_lookup(ProxyLookup {
                    answer: Some(answer),
                    ..asking
                });
            }
        });
    }

    /// One search at a time.
    pub fn find_proxies(&self) {
        if self.scanning.swap(true, Ordering::AcqRel) {
            return;
        }
        let ports: Vec<_> = {
            let mut monitor = lock(&self.monitor);
            monitor.set_scan(ProxyScan {
                done: false,
                found: Vec::new(),
            });
            monitor.local_ports().into_iter().collect()
        };
        let (probe, monitor) = (self.probe.clone(), Arc::downgrade(&self.monitor));
        let scanning = self.scanning.clone();
        thread::spawn(move || {
            let mut answers = Vec::new();
            for ports in ports.chunks(PROBES) {
                thread::scope(|scope| {
                    let asked = ports
                        .iter()
                        .map(|(port, owner)| (*port, *owner, scope.spawn(|| probe.speaks(*port))));
                    let asked: Vec<_> = asked.collect();
                    for (port, owner, speaks) in asked {
                        answers.push((port, owner, speaks.join().unwrap_or_default()));
                    }
                });
            }
            answers.retain(|(_, _, speaks)| !speaks.is_empty());
            if let Some(monitor) = monitor.upgrade() {
                let mut monitor = lock(&monitor);
                let found = answers.into_iter();
                let found =
                    found.map(|(port, owner, speaks)| monitor.local_proxy(port, owner, speaks));
                let found = found.collect();
                monitor.set_scan(ProxyScan { done: true, found });
            }
            scanning.store(false, Ordering::Release);
        });
    }

    /// Once at a time.
    pub fn check_network(&self) {
        {
            let mut monitor = lock(&self.monitor);
            if monitor.check().is_some_and(|check| !check.done) {
                return;
            }
            monitor.set_check(Check::default());
        }
        let (probe, monitor) = (self.probe.clone(), Arc::downgrade(&self.monitor));
        thread::spawn(move || {
            let mut known = Check::default();
            let tell = |known: &Check| {
                if let Some(monitor) = monitor.upgrade() {
                    lock(&monitor).set_check(known.clone());
                }
            };
            check::check(&*probe, |step| {
                known.steps.push(step);
                tell(&known);
            });
            known.done = true;
            tell(&known);
        });
    }

    pub fn trace(&self, target: String) {
        let mut monitor = lock(&self.monitor);
        let turn = self.tracing.fetch_add(1, Ordering::AcqRel) + 1;
        *monitor.route() = Some(Trace {
            target: target.clone(),
            running: true,
            ..Trace::default()
        });
        drop(monitor);
        let (probe, monitor) = (self.probe.clone(), Arc::downgrade(&self.monitor));
        let (tracing, places) = (self.tracing.clone(), self.places.clone());
        thread::spawn(move || {
            route::trace(&probe, &places, &target, TRACE_BEAT, |route| {
                let Some(monitor) = monitor.upgrade() else {
                    return false;
                };
                let mut monitor = lock(&monitor);
                // Held, so that it is not stopped in between.
                let on = tracing.load(Ordering::Acquire) == turn;
                if on {
                    *monitor.route() = Some(route.clone());
                }
                on
            });
        });
    }

    /// What was measured stays.
    pub fn stop_trace(&self) {
        let mut monitor = lock(&self.monitor);
        self.tracing.fetch_add(1, Ordering::AcqRel);
        if let Some(route) = monitor.route() {
            route.running = false;
        }
    }

    /// Once at a time.
    pub fn find_wifi(&self) {
        {
            let mut monitor = lock(&self.monitor);
            if monitor.nearby() == Some(&Nearby::Looking) {
                return;
            }
            monitor.set_nearby(Nearby::Looking);
        }
        let (probe, monitor) = (self.probe.clone(), Arc::downgrade(&self.monitor));
        thread::spawn(move || {
            let nearby = match probe.nearby() {
                Ok(found) => Nearby::Found(found),
                Err(error) if error.kind() == ErrorKind::PermissionDenied => Nearby::Refused,
                Err(_) => Nearby::Failed,
            };
            if let Some(monitor) = monitor.upgrade() {
                lock(&monitor).set_nearby(nearby);
            }
        });
    }

    pub fn close(&self, id: u64) -> Event {
        let ends = lock(&self.monitor).closable(id);
        let closed = ends.map(|(local, remote)| self.probe.close(local, remote));
        let (code, message) = match closed {
            Some(Ok(())) => return Event::ConnectionClosed,
            Some(Err(error)) => (ErrorCode::Io, error.to_string()),
            None => (ErrorCode::NotFound, "it is not open, or cannot be".into()),
        };
        Event::Error { code, message }
    }

    pub fn check_port(&self, port: u16) -> Event {
        let check = |proto| {
            if let Some(names) = lock(&self.monitor).holders(proto, port) {
                return PortUse::Taken(names);
            }
            match self.probe.listen(proto, port) {
                Ok(()) => PortUse::Free,
                Err(error) if error.kind() == ErrorKind::PermissionDenied => PortUse::Excluded,
                Err(_) => PortUse::Taken(Vec::new()),
            }
        };
        // Like `http://+:80/something/` or `https://[::]:443/`.
        let of_port = |url: &String| {
            let host = url
                .split("://")
                .nth(1)
                .and_then(|rest| rest.split('/').next());
            let written = host.and_then(|host| host.rsplit(':').next());
            written.and_then(|text| text.parse().ok()) == Some(port)
        };
        let mut reserved = self.probe.reserved_urls();
        reserved.retain(of_port);
        Event::PortCheck {
            port,
            tcp: check(Proto::Tcp),
            udp: check(Proto::Udp),
            reserved,
        }
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub(crate) fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn run(
    mut source: Box<dyn SystemSource>,
    monitor: &Arc<Mutex<Monitor>>,
    writing: &Mutex<()>,
    clock: Clock,
    stopped: &mpsc::Receiver<()>,
) {
    let sink: EventSink = {
        let monitor = monitor.clone();
        Arc::new(move |event| lock(&monitor).apply(event, clock.now_ms()))
    };
    // Before the first list, so as not to miss what starts in between.
    let mut coverage = source.start(sink.clone());
    lock(monitor).set_coverage(coverage);
    let signatures = spawn_verifier(source.verifier(), monitor);
    let mut saved = None;
    let mut usual = None;
    let archive = source.archive();

    // No lock while asking. If something fails, what was known stands, except the speed.
    for beat in 0_u64.. {
        // The other copy may have closed, or Windows be ready by now.
        let may = matches!(
            coverage.reason,
            Some(BasicReason::AlreadyRunning | BasicReason::EtwFailed)
        );
        if may && beat % SLOW_EVERY == 1 {
            coverage = source.start(sink.clone());
            lock(monitor).set_coverage(coverage);
        }
        let processes_every = match coverage.level {
            Level::Full => PROCESSES_EVERY.0,
            Level::Basic => PROCESSES_EVERY.1,
        };
        if beat % SAVE_EVERY == 0 {
            keep_usage(&*source, monitor, &mut saved);
            if coverage.level == Level::Full {
                keep_alerts(&*archive, monitor, writing, &mut usual, clock.now_ms());
            }
        }
        if beat % HISTORY_EVERY == 0 {
            keep_history(&*archive, monitor, writing, source.day());
        }
        if beat % SLOW_EVERY == 0
            && let Ok(adapters) = source.adapters()
        {
            lock(monitor).set_adapters(&adapters, clock.now_ms());
        }
        if beat % RULES_EVERY == 0
            && let Ok(inbound) = source.inbound()
        {
            lock(monitor).set_inbound(inbound);
        }
        if beat % RULES_EVERY == 0
            && coverage.level == Level::Full
            && let Ok(text) = source.hosts()
        {
            lock(monitor).set_hosts(&text, clock.now_ms());
        }
        if beat % SLOW_EVERY == 0 {
            let places = lock(monitor).places();
            places.refresh();
        }
        if beat % SLOW_EVERY == 0
            && let Ok(proxies) = source.proxies()
        {
            lock(monitor).set_proxies(proxies, clock.now_ms());
        }
        if beat % COUNTERS_EVERY == 0 {
            let counters = source.counters().unwrap_or_default();
            lock(monitor).set_counters(counters, clock.now_ms());
        }
        let sockets = source.sockets();
        let strangers = matches!(&sockets, Ok(sockets) if lock(monitor).has_strangers(sockets));
        if (strangers || beat % processes_every == 0)
            && let Ok(processes) = source.processes()
        {
            lock(monitor).set_processes(processes, clock.now_ms());
        }
        if let Ok(sockets) = sockets {
            lock(monitor).set_sockets(&sockets, clock.now_ms());
        }
        if beat % SLOW_EVERY == 0
            && let Ok(services) = source.services()
        {
            lock(monitor).set_services(services);
        }
        if beat % SLOW_EVERY == 0
            && let Ok(names) = source.names()
        {
            lock(monitor).set_names(names);
        }
        if beat % STATS_EVERY == 0 && coverage.level == Level::Full {
            let targets = lock(monitor).stats_targets(STATS_PER_TURN);
            let stats = source.tcp_stats(&targets);
            lock(monitor).set_stats(&targets, stats);
        }

        let (today, hour) = (source.day(), source.hour());
        let lost = source.lost_events();
        let mut monitor = lock(monitor);
        match lost {
            Some(lost) => monitor.set_lost_events(lost),
            // Otherwise it would say that nobody uses the network.
            None => {
                coverage = Coverage {
                    level: Level::Basic,
                    reason: Some(BasicReason::EtwFailed),
                };
                monitor.set_coverage(coverage);
            }
        }
        monitor.count_usage(today);
        monitor.note_history(hour, clock.now_ms(), false);
        monitor.tick(clock.now_ms());
        for path in monitor.take_pending_paths() {
            let _ = signatures.send(path);
        }
        drop(monitor);

        if stopped.recv_timeout(BEAT) != Err(RecvTimeoutError::Timeout) {
            break;
        }
    }
    let today = source.day();
    lock(monitor).count_usage(today);
    lock(monitor).note_history(source.hour(), clock.now_ms(), true);
    keep_usage(&*source, monitor, &mut saved);
    if usual.is_some() {
        keep_alerts(&*archive, monitor, writing, &mut usual, clock.now_ms());
    }
    keep_history(&*archive, monitor, writing, today);
}

/// Saves them if they have changed. `saved` is what the disk has: until it can be read there are none.
fn keep_alerts(
    archive: &dyn Archive,
    monitor: &Mutex<Monitor>,
    writing: &Mutex<()>,
    saved: &mut Option<Alerts>,
    now_ms: u64,
) {
    let _writing = lock(writing);
    if saved.is_none() {
        let found = match archive.load_alerts() {
            Ok(found) => found,
            // It has been set aside, and it learns again.
            Err(error) if error.kind() == ErrorKind::InvalidData => Alerts::default(),
            Err(_) => return, // it is tried again in a minute
        };
        lock(monitor).start_alerts(found.clone(), now_ms);
        *saved = Some(found);
    }
    let alerts = lock(monitor).alerts().cloned();
    if *saved != alerts
        && let Some(alerts) = alerts
        && archive.save_alerts(&alerts).is_ok()
    {
        *saved = Some(alerts);
    }
}

/// Saves what is new and removes what is too old.
fn keep_history(archive: &dyn Archive, monitor: &Mutex<Monitor>, writing: &Mutex<()>, today: u32) {
    let _writing = lock(writing);
    let pending = lock(monitor).journal().pending();
    for (day, read) in pending {
        if !read {
            // Until it can be read nothing is written, so as not to lose it.
            let Ok(found) = archive.load(day) else {
                continue;
            };
            lock(monitor).journal().merge(day, found);
        }
        let rows = lock(monitor).journal().rows(day);
        if archive.save(day, &rows).is_ok() {
            lock(monitor).journal().saved(day, &rows, today);
        }
    }
    let kept = archive.days().unwrap_or_default().into_iter();
    for day in expired(kept, KEPT, today) {
        let _ = archive.remove(day); // it is tried again the next time
    }
}

/// Saves it if it has changed. `saved` is what the disk has: until it can be read nothing is
/// written, so as not to lose it.
fn keep_usage(source: &dyn SystemSource, monitor: &Mutex<Monitor>, saved: &mut Option<Usage>) {
    if saved.is_none() {
        match source.load_usage() {
            Ok(found) => {
                lock(monitor).merge_usage(found.clone());
                *saved = Some(found);
            }
            Err(error) if error.kind() == ErrorKind::InvalidData => lock(monitor).lose_usage(),
            Err(_) => {} // it is tried again in a minute
        }
    }
    let usage = lock(monitor).usage().clone();
    if saved.as_ref().is_some_and(|saved| *saved != usage) && source.save_usage(&usage).is_ok() {
        *saved = Some(usage);
    }
}

/// Checking a signature costs tenths of a second: it goes on its own thread.
fn spawn_verifier(verify: Verifier, monitor: &Arc<Mutex<Monitor>>) -> mpsc::Sender<String> {
    let (sender, paths) = mpsc::channel::<String>();
    let monitor = Arc::downgrade(monitor);
    thread::spawn(move || {
        for path in paths {
            let signature = verify(&path);
            let Some(monitor) = monitor.upgrade() else {
                break; // the engine no longer exists
            };
            lock(&monitor).set_signature(&path, signature);
        }
    });
    sender
}
