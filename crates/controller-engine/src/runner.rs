//! The thread that asks the system and feeds the `Monitor`.

use std::{
    io::ErrorKind,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use controller_protocol::{Event, Level, PortUse, Proto, ProxyAnswer, ProxyLookup, ProxyScan};

use crate::{
    monitor::Monitor,
    system::{Coverage, EventSink, Probe, SystemSource, Verifier},
    usage::Usage,
};

const BEAT: Duration = Duration::from_millis(500);
// How many beats between questions, for each thing.
const COUNTERS_EVERY: u64 = 2;
const STATS_EVERY: u64 = 4;
const SLOW_EVERY: u64 = 10;
/// A minute: it is the most that is lost if the machine goes out.
const SAVE_EVERY: u64 = 120;
/// With ETW, the process list only serves to correct missed notices.
const PROCESSES_EVERY: (u64, u64) = (20, 4);
const STATS_PER_TURN: usize = 500;
/// How many programs are asked at once whether they are a proxy.
const PROBES: usize = 16;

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

pub struct Runner {
    pub(crate) monitor: Arc<Mutex<Monitor>>,
    clock: Clock,
    pub(crate) probe: Arc<dyn Probe>,
    scanning: Arc<AtomicBool>,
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
        let (stop, stopped) = mpsc::channel();
        let shared = monitor.clone();
        let thread = thread::spawn(move || run(source, &shared, clock, &stopped));
        Self {
            monitor,
            clock,
            probe,
            scanning: Arc::default(),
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
    clock: Clock,
    stopped: &mpsc::Receiver<()>,
) {
    let sink: EventSink = {
        let monitor = monitor.clone();
        Arc::new(move |event| lock(&monitor).apply(event, clock.now_ms()))
    };
    // Before the first list, so as not to miss what starts in between.
    let coverage = source.start(sink);
    lock(monitor).set_coverage(coverage);
    let processes_every = match coverage.level {
        Level::Full => PROCESSES_EVERY.0,
        Level::Basic => PROCESSES_EVERY.1,
    };
    let signatures = spawn_verifier(source.verifier(), monitor);
    let mut saved = None;

    // No lock while asking. If something fails, what was known stands, except the speed.
    for beat in 0_u64.. {
        if beat % SAVE_EVERY == 0 {
            keep_usage(&*source, monitor, &mut saved);
        }
        if beat % SLOW_EVERY == 0
            && let Ok(adapters) = source.adapters()
        {
            lock(monitor).set_adapters(&adapters);
        }
        if beat % SLOW_EVERY == 0
            && let Ok(proxies) = source.proxies()
        {
            lock(monitor).set_proxies(proxies);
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

        let today = source.day();
        let mut monitor = lock(monitor);
        monitor.set_lost_events(source.lost_events());
        monitor.count_usage(today);
        monitor.tick(clock.now_ms());
        for path in monitor.take_pending_paths() {
            let _ = signatures.send(path);
        }
        drop(monitor);

        if stopped.recv_timeout(BEAT) != Err(RecvTimeoutError::Timeout) {
            break;
        }
    }
    lock(monitor).count_usage(source.day());
    keep_usage(&*source, monitor, &mut saved);
}

/// Saves it if it has changed. `saved` is what the disk has: until it can be read nothing is
/// written, so as not to lose it.
fn keep_usage(source: &dyn SystemSource, monitor: &Mutex<Monitor>, saved: &mut Option<Usage>) {
    if saved.is_none()
        && let Ok(found) = source.load_usage()
    {
        lock(monitor).merge_usage(found.clone());
        *saved = Some(found);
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
